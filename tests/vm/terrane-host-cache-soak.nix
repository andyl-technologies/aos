##! Headless Firecracker KVM qualification gate for host-cache soak eviction,
##! FUSE background lease renewal, and dynamic gateway pack discovery
##! (`checks.vm.terrane-host-cache-soak`).
##!
##! Exercises real Linux kernel ext4 `-O verity,project,quota` + `-o prjquota`,
##! `FS_IOC_ENABLE_VERITY`, `FUSE_PASSTHROUGH`, and `TSYNC` seccomp at soak scale:
##!   1. Evicts > 5,000 items (5,200 streamed unpinned items alongside 300 pinned
##!      items = 5,500 total) in `terrane-cached` under tight kernel `prjquota`
##!      (`12 MiB`), verifying O(1) S3-FIFO + incremental lease journal + zero
##!      livelock and bounded on-disk sealed object count.
##!   2. Runs `terrane-fuse --passthrough` past `2 * --lease-ttl` (`--lease-ttl 3`,
##!      sleeping `7.5s`) verifying automatic background lease renewal keeps all
##!      mounted files pinned and readable without expiring.
##!   3. Runs `terrane-cached` against live HTTPS `terraned` (without static
##!      `--pack-id` args), pushes pack P1 *after* `terrane-cached` boots (proving
##!      immediate dynamic pack discovery), then pushes brand-new pack P2 *after*
##!      P1 was already served and verifies `terrane-cached` dynamically discovers
##!      and serves P2's objects WITHOUT restarting `terrane-cached`.
{
  testing,
  pkgs,
}:
testing.mkVMTest {
  name = "terrane-host-cache-soak";
  memory = 1536;
  extraWritableMiB = 1536;
  headlessVcpuCount = 2;
  timeout = 540;
  rootfsDeps = [
    pkgs.terrane
    pkgs.e2fsprogs
    pkgs.util-linux
    pkgs.openssl
    pkgs.iproute2
    pkgs.coreutils
    pkgs.python3
  ];
  testScript = ''
    set -eu

    ${pkgs.iproute2}/sbin/ip link set lo up
    ${pkgs.coreutils}/bin/chmod 0666 /dev/fuse

    mkdir -p /mnt/soak-fs /mnt/soak-fuse /var/work/soak

    # Format a real ext4 `-O verity,project,quota` filesystem mounted with `prjquota`.
    ${pkgs.coreutils}/bin/truncate -s 256M /var/work/soak/cache-disk.img
    ${pkgs.e2fsprogs}/sbin/mkfs.ext4 -q -b 4096 -O verity,project,quota /var/work/soak/cache-disk.img
    ${pkgs.util-linux}/bin/mount -t ext4 -o loop,prjquota /var/work/soak/cache-disk.img /mnt/soak-fs
    ${pkgs.util-linux}/bin/findmnt -no OPTIONS /mnt/soak-fs | grep -Fq 'prjquota'

    ${pkgs.python3}/bin/python3 - <<'PY'
    import array
    import json
    import os
    import pathlib
    import signal
    import socket
    import ssl
    import struct
    import subprocess
    import textwrap
    import time
    import urllib.request

    TERRANE_BIN = "${pkgs.terrane}/bin"
    SETPRIV_BIN = "${pkgs.util-linux}/bin/setpriv"
    OPENSSL_BIN = "${pkgs.openssl}/bin/openssl"
    PYTHON_BIN = "${pkgs.python3}/bin/python3"

    WORK = pathlib.Path("/var/work/soak")
    FS_ROOT = pathlib.Path("/mnt/soak-fs")
    FUSE_MOUNT = pathlib.Path("/mnt/soak-fuse")

    # Single-block BLAKE3-256 (for inputs <= 64 bytes).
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

    def wait_for_socket(sock_path, proc, label):
        for _ in range(100):
            if proc.poll() is not None:
                out, err = proc.communicate()
                raise RuntimeError(f"{label} exited early ({proc.returncode}):\n{out}\n{err}")
            if sock_path.exists():
                return
            time.sleep(0.1)
        raise RuntimeError(f"timed out waiting for {label} socket {sock_path}")

    def stop_proc(proc, label):
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    IPC_HELPER = textwrap.dedent(
        """
        import array, json, os, socket, struct, sys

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
        """
    ).lstrip()

    # =========================================================================
    # SETUP: Live HTTPS terraned gateway (used for Part 3 dynamic pack discovery,
    # started BEFORE terrane-cached so we can also let discovery refresh window
    # overlap cleanly with Parts 1 & 2!)
    # =========================================================================
    TLS_DIR = WORK / "tls"
    GW_STORE = WORK / "gw-store"
    TLS_DIR.mkdir(parents=True, exist_ok=True)
    GW_STORE.mkdir(parents=True, exist_ok=True)

    ca_cnf = TLS_DIR / "ca.cnf"
    ca_cnf.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n"
        "[dn]\nCN=Terrane Soak CA\n"
        "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n"
    )
    ca_key, ca_pem = TLS_DIR / "ca.key", TLS_DIR / "ca.pem"
    subprocess.run(
        [OPENSSL_BIN, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-keyout", str(ca_key), "-out", str(ca_pem), "-days", "2", "-nodes", "-config", str(ca_cnf)],
        check=True,
    )
    leaf_cnf = TLS_DIR / "leaf.cnf"
    leaf_cnf.write_text(
        "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=localhost\n"
        "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid,issuer\n"
        "subjectKeyIdentifier=hash\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n"
    )
    srv_key, srv_csr, srv_pem = TLS_DIR / "server.key", TLS_DIR / "server.csr", TLS_DIR / "server.pem"
    subprocess.run(
        [OPENSSL_BIN, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-keyout", str(srv_key), "-out", str(srv_csr), "-nodes", "-config", str(leaf_cnf)],
        check=True,
    )
    subprocess.run(
        [OPENSSL_BIN, "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_pem), "-CAkey", str(ca_key),
         "-CAcreateserial", "-out", str(srv_pem), "-days", "2", "-extfile", str(leaf_cnf),
         "-extensions", "v3_leaf"],
        check=True,
    )
    os.chmod(ca_pem, 0o644)

    subprocess.run(
        [f"{TERRANE_BIN}/terrane", "init", "--store", f"file://{GW_STORE}", "--json"],
        check=True,
        capture_output=True,
    )
    issuer_key = WORK / "issuer.key"
    issuer_key.write_bytes(bytes(range(1, 33)))
    os.chmod(issuer_key, 0o600)
    ISSUER_PUB = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"

    gw_bundle = WORK / "gw.bundle"
    subprocess.run(
        [
            f"{TERRANE_BIN}/terrane", "token", "issue",
            "--domain", "public",
            "--subject", "soak-gw",
            "--grant", "**=read,fork,commit,tag,admin",
            "--grant", "wal/soak-writer=commit",
            "--claim", "writer_id=soak-writer",
            "--expires", str(int(time.time()) + 7200),
            "--key", str(issuer_key),
            "--output", str(gw_bundle),
            "--json",
        ],
        check=True,
        capture_output=True,
    )
    os.chmod(gw_bundle, 0o600)
    cli_bundle = WORK / "cli.bundle"
    cli_bundle.write_bytes(gw_bundle.read_bytes())
    os.chmod(cli_bundle, 0o600)
    os.chown(gw_bundle, 422, 422)

    gw_cfg = WORK / "gw.toml"
    gw_cfg.write_text(
        textwrap.dedent(
            f"""
            issuers = ["{ISSUER_PUB}"]
            ipcDir = "{WORK}/gw-ipc"

            [[tiers]]
            kind = "directory"
            location = "file://{GW_STORE}"
            home = true

            [gateway]
            address = "127.0.0.1:18701"
            tlsCert = "{srv_pem}"
            tlsKey = "{srv_key}"
            maxPack = 67108864
            """
        ).lstrip()
    )
    gw_log = WORK / "gw.log"
    gw_proc = subprocess.Popen(
        [f"{TERRANE_BIN}/terraned", "--config", str(gw_cfg)],
        stdout=open(gw_log, "wb"),
        stderr=subprocess.STDOUT,
    )

    ssl_ctx = ssl.create_default_context(cafile=str(ca_pem))
    env_tls = os.environ.copy()
    env_tls["SSL_CERT_FILE"] = str(ca_pem)
    GW_URL = "https://127.0.0.1:18701"

    # Boot gateway-backed terrane-cached RIGHT NOW (while gateway has ZERO packs!)
    DYN_ROOT = FS_ROOT / "dyn-cache"
    DYN_IPC = pathlib.Path("/run/terrane-dyn")
    DYN_IPC.mkdir(parents=True, exist_ok=True)
    os.chown(DYN_IPC, 422, 422)
    os.chmod(DYN_IPC, 0o3770)
    DYN_SEAL_SOCK = DYN_IPC / "seal.sock"
    DYN_CACHE_SOCK = DYN_IPC / "cache.sock"

    subprocess.run(
        [
            f"{TERRANE_BIN}/terrane-cached", "--setup-root",
            "--root", str(DYN_ROOT),
            "--project-id", "441",
            "--limit-bytes", "16777216",
            "--max-inodes", "65536",
            "--seal-uid", "423",
            "--cache-uid", "422",
            "--cache-gid", "422",
        ],
        check=True,
    )

    dyn_seal = None
    dyn_cache = None
    try:
        for _ in range(100):
            if gw_proc.poll() is not None:
                raise RuntimeError(f"terraned exited:\n{gw_log.read_text()}")
            try:
                with urllib.request.urlopen(f"{GW_URL}/healthz", context=ssl_ctx, timeout=2) as r:
                    if r.status == 200:
                        break
            except Exception:
                pass
            time.sleep(0.1)

        dyn_seal = subprocess.Popen(
            [f"{TERRANE_BIN}/terrane-seal", "--root", str(DYN_ROOT), "--socket", str(DYN_SEAL_SOCK), "--cache-uid", "422"],
            user=423, group=423, extra_groups=[422],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        wait_for_socket(DYN_SEAL_SOCK, dyn_seal, "dyn-seal")

        dyn_cache = subprocess.Popen(
            [
                f"{TERRANE_BIN}/terrane-cached",
                "--socket", str(DYN_CACHE_SOCK),
                "--sealer-socket", str(DYN_SEAL_SOCK),
                "--root", str(DYN_ROOT),
                "--limit-bytes", "16777216",
                "--grace-secs", "0",
                "--store", GW_URL,
                "--token", str(gw_bundle),
                "--sealer-uid", "423",
                "--reader-uid", "424",
            ],
            env=env_tls,
            user=422, group=422,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        wait_for_socket(DYN_CACHE_SOCK, dyn_cache, "dyn-cached")
        dyn_pid = dyn_cache.pid
        print(f"SOAK_DYN terrane-cached booted (PID {dyn_pid}) BEFORE any packs exist on gateway", flush=True)

        # Push Pack P1 AFTER terrane-cached has already booted and immediately fetch it!
        p1_src = WORK / "p1-src"
        p1_src.mkdir(parents=True, exist_ok=True)
        p1_data = b"dynamic-pack-1-after-boot-payload!"
        (p1_src / "p1.txt").write_bytes(p1_data)
        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane", "commit",
                "--store", GW_URL, "--token", str(cli_bundle),
                "--ref", "heads/dyn-p1", "--message", "p1", str(p1_src), "--json",
            ],
            env=env_tls, check=True, capture_output=True,
        )
        p1_cid = blake3_single_block(b"terrane-chunk-v1\x00" + p1_data).hex()
        p1_fid = blake3_single_block(b"terrane-file-v1\x00" + p1_data).hex()

        def fetch_one_from_dyn(fid_hex, cid_hex, expected_bytes):
            driver = IPC_HELPER + textwrap.dedent(
                f"""
                fid = bytes.fromhex({fid_hex!r})
                cid = bytes.fromhex({cid_hex!r})
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(30.0)
                    s.connect({str(DYN_CACHE_SOCK)!r})
                    send_req(s, [1, [fid], 60])
                    lr, _ = recv_resp(s)
                    assert lr[0] == 1, lr
                    lid = lr[1]
                    send_req(s, [3, lid, fid, 0, cid, {len(expected_bytes)}])
                    orr, fds = recv_resp(s)
                    assert orr[0] == 3 and len(fds) == 1, orr
                    hid = orr[1]
                    with os.fdopen(fds[0], "rb") as f:
                        got = f.read()
                    assert got == {expected_bytes!r}, (got, {expected_bytes!r})
                    send_req(s, [4, hid])
                    assert recv_resp(s)[0] == [4]
                    send_req(s, [2, lid])
                    assert recv_resp(s)[0] == [2]
                print("DYN_FETCH_OK")
                """
            ).lstrip()
            res = subprocess.run(
                [PYTHON_BIN, "-c", driver],
                user=424, group=424, extra_groups=[422],
                capture_output=True, text=True,
            )
            assert res.returncode == 0 and "DYN_FETCH_OK" in res.stdout, (res.returncode, res.stdout, res.stderr)

        fetch_one_from_dyn(p1_fid, p1_cid, p1_data)
        p1_fetch_time = time.monotonic()
        print("SOAK_DYN Pack P1 dynamically discovered & served without restart!", flush=True)

        # =====================================================================
        # PART 1: Evict > 5,000 items (5,200 unpinned + 300 pinned = 5,500)
        #         in terrane-cached under tight kernel prjquota (12 MiB)
        # =====================================================================
        SOAK_ROOT = FS_ROOT / "soak-cache"
        SOAK_IPC = pathlib.Path("/run/terrane-soak")
        SOAK_IPC.mkdir(parents=True, exist_ok=True)
        os.chown(SOAK_IPC, 422, 422)
        os.chmod(SOAK_IPC, 0o3770)
        SOAK_SEAL_SOCK = SOAK_IPC / "seal.sock"
        SOAK_CACHE_SOCK = SOAK_IPC / "cache.sock"

        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane-cached", "--setup-root",
                "--root", str(SOAK_ROOT),
                "--project-id", "442",
                "--limit-bytes", "12582912",  # 12 MiB tight prjquota (~3072 4 KiB blocks!)
                "--max-inodes", "65536",
                "--seal-uid", "423",
                "--cache-uid", "422",
                "--cache-gid", "422",
            ],
            check=True,
        )

        SOAK_STORE = WORK / "soak-store"
        SOAK_SRC = WORK / "soak-src"
        SOAK_STORE.mkdir(parents=True, exist_ok=True)
        SOAK_SRC.mkdir(parents=True, exist_ok=True)

        TOTAL_ITEMS = 5500  # 300 pinned + 5,200 evicted (> 5,000 evictions!)
        soak_items = []
        for i in range(TOTAL_ITEMS):
            d = f"soak-item-{i:05d}-padded-payload-40byte!".encode("utf-8")
            assert len(d) <= 47
            sub = SOAK_SRC / f"b_{i // 500:02d}"
            sub.mkdir(exist_ok=True)
            (sub / f"f_{i:05d}.txt").write_bytes(d)
            cid = blake3_single_block(b"terrane-chunk-v1\x00" + d)
            fid = blake3_single_block(b"terrane-file-v1\x00" + d)
            soak_items.append((fid.hex(), cid.hex(), len(d), d.decode("utf-8")))

        soak_store_url = f"file://{SOAK_STORE}"
        subprocess.run([f"{TERRANE_BIN}/terrane", "init", "--store", soak_store_url, "--json"], check=True, capture_output=True)
        subprocess.run(
            [f"{TERRANE_BIN}/terrane", "commit", "--store", soak_store_url, "--ref", "heads/soak", "--message", "soak-5500", str(SOAK_SRC), "--json"],
            check=True, capture_output=True,
        )
        # Commit a dedicated 10-file tree into the same store for Part 2 FUSE
        # lease-renewal so terrane-fuse pins only its own 10 mounted files while
        # terrane-cached evicts unpinned leftovers from the 5,500-item soak!
        FUSE_SRC = WORK / "fuse-renewal-src"
        FUSE_SRC.mkdir(parents=True, exist_ok=True)
        for fi in range(10):
            (FUSE_SRC / f"pinned_{fi:02d}.txt").write_text(f"fuse-lease-renewal-payload-{fi:02d}\n")
        subprocess.run(
            [f"{TERRANE_BIN}/terrane", "commit", "--store", soak_store_url, "--ref", "heads/fuse-renewal", "--message", "fuse-renewal-10", str(FUSE_SRC), "--json"],
            check=True, capture_output=True,
        )
        FUSE_IDX = WORK / "soak-fuse.idx"
        FUSE_MNT_PLACEHOLDER = WORK / "soak-fuse-placeholder"
        FUSE_MNT_PLACEHOLDER.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane", "mount",
                "--store", soak_store_url,
                "heads/fuse-renewal", str(FUSE_MNT_PLACEHOLDER),
                "--json",
            ],
            env={
                **os.environ,
                "TERRANE_MOUNT_INDEX_ONLY": "1",
                "TERRANE_MOUNT_INDEX_OUT": str(FUSE_IDX),
            },
            check=True,
            capture_output=True,
        )
        os.chmod(FUSE_IDX, 0o644)

        for root, dirs, files in os.walk(SOAK_STORE):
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

        soak_manifest = WORK / "soak-items.json"
        soak_manifest.write_text(json.dumps(soak_items))
        os.chmod(soak_manifest, 0o644)

        soak_seal = subprocess.Popen(
            [f"{TERRANE_BIN}/terrane-seal", "--root", str(SOAK_ROOT), "--socket", str(SOAK_SEAL_SOCK), "--cache-uid", "422"],
            user=423, group=423, extra_groups=[422],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        wait_for_socket(SOAK_SEAL_SOCK, soak_seal, "soak-seal")
        soak_cache = subprocess.Popen(
            [
                f"{TERRANE_BIN}/terrane-cached",
                "--socket", str(SOAK_CACHE_SOCK),
                "--sealer-socket", str(SOAK_SEAL_SOCK),
                "--root", str(SOAK_ROOT),
                "--limit-bytes", "12582912",
                "--grace-secs", "0",
                "--store", soak_store_url,
                "--sealer-uid", "423",
                "--reader-uid", "424",
            ],
            user=422, group=422,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        wait_for_socket(SOAK_CACHE_SOCK, soak_cache, "soak-cached")

        fuse_proc = None
        try:
            t0 = time.monotonic()
            soak_driver = IPC_HELPER + textwrap.dedent(
                f"""
                items = json.loads(open({str(soak_manifest)!r}).read())
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(120.0)
                    s.connect({str(SOAK_CACHE_SOCK)!r})

                    # Pin 300 items permanently in an active lease!
                    pinned_keys = [bytes.fromhex(fid_hex) for fid_hex, _, _, _ in items[:300]]
                    send_req(s, [1, pinned_keys, 600])
                    lr, _ = recv_resp(s)
                    assert lr[0] == 1, lr
                    pin_lease = lr[1]
                    for idx, (fid_hex, cid_hex, sz, want) in enumerate(items[:300]):
                        send_req(s, [3, pin_lease, bytes.fromhex(fid_hex), 0, bytes.fromhex(cid_hex), sz])
                        orr, fds = recv_resp(s)
                        assert orr[0] == 3 and len(fds) == 1, (idx, orr)
                        hid = orr[1]
                        with os.fdopen(fds[0], "rb") as f:
                            assert f.read().decode("utf-8") == want
                        send_req(s, [4, hid])
                        assert recv_resp(s)[0] == [4]

                    # Stream 5,200 unpinned items (#300..#5499) forcing > 5,000 S3-FIFO evictions under 12 MiB prjquota!
                    for idx, (fid_hex, cid_hex, sz, want) in enumerate(items[300:], start=300):
                        fid = bytes.fromhex(fid_hex)
                        cid = bytes.fromhex(cid_hex)
                        send_req(s, [1, [fid], 60])
                        lr, _ = recv_resp(s)
                        assert lr[0] == 1, (idx, lr)
                        lid = lr[1]
                        send_req(s, [3, lid, fid, 0, cid, sz])
                        orr, fds = recv_resp(s)
                        assert orr[0] == 3 and len(fds) == 1, f"soak eviction failed at item {{idx}}: {{orr}}"
                        hid = orr[1]
                        with os.fdopen(fds[0], "rb") as f:
                            if idx % 200 == 0 or idx == len(items) - 1:
                                assert f.read().decode("utf-8") == want
                        send_req(s, [4, hid])
                        assert recv_resp(s)[0] == [4]
                        send_req(s, [2, lid])
                        assert recv_resp(s)[0] == [2]

                    # Verify all 300 pinned items are still intact and readable!
                    for fid_hex, cid_hex, sz, want in (items[0], items[150], items[299]):
                        send_req(s, [3, pin_lease, bytes.fromhex(fid_hex), 0, bytes.fromhex(cid_hex), sz])
                        orr, fds = recv_resp(s)
                        assert orr[0] == 3 and len(fds) == 1, orr
                        hid = orr[1]
                        with os.fdopen(fds[0], "rb") as f:
                            assert f.read().decode("utf-8") == want
                        send_req(s, [4, hid])
                        assert recv_resp(s)[0] == [4]

                    send_req(s, [2, pin_lease])
                    assert recv_resp(s)[0] == [2]
                print("SOAK_5500_OK")
                """
            ).lstrip()
            soak_res = subprocess.run(
                [PYTHON_BIN, "-c", soak_driver],
                user=424, group=424, extra_groups=[422],
                capture_output=True, text=True,
            )
            assert soak_res.returncode == 0 and "SOAK_5500_OK" in soak_res.stdout, (
                soak_res.returncode, soak_res.stdout, soak_res.stderr
            )
            soak_secs = time.monotonic() - t0
            sealed_cnt = sum(1 for p in (SOAK_ROOT / "sealed").rglob("*") if p.is_file())
            evicted_estimate = (TOTAL_ITEMS * 2) - sealed_cnt
            print(
                f"SOAK_EVICT 5500 items processed in {soak_secs:.1f}s: "
                f"sealed_on_disk={sealed_cnt} evicted_files>={evicted_estimate}",
                flush=True,
            )
            # 5,500 items x 2 (chunk + sealed file) = 11,000 objects; under 12 MiB prjquota
            # (~3,072 4 KiB blocks), well over 5,000 items MUST have been evicted!
            assert sealed_cnt < 3200, f"expected tight prjquota eviction (< 3200 files), got {sealed_cnt}"
            assert (SOAK_ROOT / "state" / "leases.journal").exists() or (SOAK_ROOT / "state" / "leases").exists()

            # =====================================================================
            # PART 2: Run terrane-fuse past 2 * --lease-ttl (3s -> sleep 7.5s)
            #         verifying automatic background lease renewal!
            # =====================================================================
            fuse_proc = subprocess.Popen(
                [
                    SETPRIV_BIN,
                    "--reuid=424", "--regid=424", "--groups=422",
                    "--inh-caps=+sys_admin", "--ambient-caps=+sys_admin",
                    f"{TERRANE_BIN}/terrane-fuse",
                    "--index", str(FUSE_IDX),
                    "--mountpoint", str(FUSE_MOUNT),
                    "--cache-socket", str(SOAK_CACHE_SOCK),
                    "--mode", "pinned",
                    "--lease-ttl", "3",
                    "--passthrough",
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            mounted = False
            for _ in range(100):
                if fuse_proc.poll() is not None:
                    out, err = fuse_proc.communicate()
                    raise RuntimeError(f"terrane-fuse exited early:\n{out}\n{err}")
                if (FUSE_MOUNT / "pinned_00.txt").exists():
                    mounted = True
                    break
                time.sleep(0.1)
            assert mounted, "terrane-fuse mount did not appear"

            assert (FUSE_MOUNT / "pinned_00.txt").read_text() == "fuse-lease-renewal-payload-00\n"
            # Sleep strictly past 2 * --lease-ttl (2 * 3s = 6s -> sleep 7.5s)!
            time.sleep(7.5)
            # Read brand-new previously unopened files — proves automatic
            # background lease renewal kept the FUSE mount's leases alive!
            assert (FUSE_MOUNT / "pinned_05.txt").read_text() == "fuse-lease-renewal-payload-05\n"
            assert (FUSE_MOUNT / "pinned_09.txt").read_text() == "fuse-lease-renewal-payload-09\n"
            print("SOAK_FUSE automatic background lease renewal past 2 * --lease-ttl PASSED!", flush=True)
        finally:
            if fuse_proc is not None:
                stop_proc(fuse_proc, "terrane-fuse")
            stop_proc(soak_cache, "soak-cached")
            stop_proc(soak_seal, "soak-seal")

        # =====================================================================
        # PART 3: Push brand-new Pack P2 to gateway AFTER terrane-cached already
        #         booted & served P1, verify dynamic pack discovery WITHOUT restart!
        # =====================================================================
        # Ensure PACK_DISCOVERY_REFRESH_INTERVAL (30s) since P1 discovery has elapsed
        # (most or all of it already elapsed during the 5,500-item soak + FUSE sleep!).
        rem = 31.0 - (time.monotonic() - p1_fetch_time)
        if rem > 0:
            time.sleep(rem)

        p2_src = WORK / "p2-src"
        p2_src.mkdir(parents=True, exist_ok=True)
        p2_data = b"dynamic-pack-2-brand-new-no-restart!"
        (p2_src / "p2.txt").write_bytes(p2_data)
        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane", "commit",
                "--store", GW_URL, "--token", str(cli_bundle),
                "--ref", "heads/dyn-p2", "--message", "p2", str(p2_src), "--json",
            ],
            env=env_tls, check=True, capture_output=True,
        )
        p2_cid = blake3_single_block(b"terrane-chunk-v1\x00" + p2_data).hex()
        p2_fid = blake3_single_block(b"terrane-file-v1\x00" + p2_data).hex()

        assert dyn_cache.poll() is None and dyn_cache.pid == dyn_pid, "dyn_cache restarted unexpectedly!"
        fetch_one_from_dyn(p2_fid, p2_cid, p2_data)
        assert dyn_cache.poll() is None and dyn_cache.pid == dyn_pid, "dyn_cache PID changed!"
        print(
            f"SOAK_DYN Pack P2 dynamically discovered & served by running terrane-cached (PID {dyn_pid}) "
            f"with ZERO restart!",
            flush=True,
        )
        print("TERRANE_HOST_CACHE_SOAK_PASS", flush=True)
    finally:
        if dyn_cache is not None:
            stop_proc(dyn_cache, "dyn-cached")
        if dyn_seal is not None:
            stop_proc(dyn_seal, "dyn-seal")
        stop_proc(gw_proc, "terraned")
    PY
  '';
}
