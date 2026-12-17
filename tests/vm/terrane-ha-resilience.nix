##! Headless Firecracker KVM qualification gate for HA resilience, DoS resistance,
##! high-rate authenticated throughput, and multi-replica coherence
##! (`checks.vm.terrane-ha-resilience`).
##!
##! Verifies:
##!   1. 1,200 concurrent idle keep-alive (600) + slowloris (600) sockets held
##!      open simultaneously against `terraned` without wedging healthy traffic
##!      (50 healthy requests complete with 100% HTTP 200 and low p95 latency),
##!      plus automatic slowloris reaping after `http1HeaderReadTimeoutSecs`.
##!   2. > 500 req/s authenticated `Authorization: Terrane` + Ed25519
##!      `Terrane-Proof` traffic exercising `ShardedReplayCache` + concurrent
##!      reads while slow chunked OCI uploads are simultaneously in flight.
##!   3. Two `terraned` replicas behind a strict round-robin HTTP/1.1 reverse
##!      proxy over shared storage & shared `stagingDir`, verifying cross-replica
##!      multi-step OCI upload staging (`POST` -> replica-1, `PATCH` -> replica-2,
##!      `PUT` -> replica-1, `GET` -> replica-2) and `refresh_from_store`
##!      convergence across replicas.
##!   4. `< 20 KiB` deeply nested (600 levels > `MAX_NAR_DEPTH = 512`) `.nar.zst`
##!      payload cleanly rejected with HTTP 4xx and ZERO `SIGSEGV`/daemon crash
##!      (`terraned` PID unchanged and `/healthz` 200 afterward).
{
  testing,
  pkgs,
}:
testing.mkVMTest {
  name = "terrane-ha-resilience";
  memory = 2048;
  extraWritableMiB = 1024;
  headlessVcpuCount = 4;
  timeout = 420;
  rootfsDeps = [
    pkgs.terrane
    pkgs.zstd
    pkgs.openssl
    pkgs.iproute2
    pkgs.coreutils
    pkgs.python3
  ];
  testScript = ''
    set -eu

    ${pkgs.iproute2}/sbin/ip link set lo up
    ulimit -n 8192

    ${pkgs.python3}/bin/python3 - <<'PY'
    import base64
    import ctypes
    import hashlib
    import http.client
    import http.server
    import json
    import os
    import pathlib
    import shutil
    import signal
    import socket
    import socketserver
    import struct
    import subprocess
    import textwrap
    import threading
    import time
    import urllib.error
    import urllib.request

    TERRANE_BIN = "${pkgs.terrane}/bin"
    ZSTD_BIN = "${pkgs.zstd}/bin/zstd"
    LIBCRYPTO_PATH = "${pkgs.openssl}/lib/libcrypto.so"

    WORK = pathlib.Path("/var/work/terrane-ha")
    STORE_DIR = WORK / "store"
    STAGING_DIR = WORK / "staging"
    KEYS_DIR = WORK / "keys"
    for d in (WORK, STORE_DIR, STAGING_DIR, KEYS_DIR):
        d.mkdir(parents=True, exist_ok=True)

    # ---- Canonical CBOR + OpenSSL ctypes Ed25519 Terrane-Proof signer ----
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
        major, ai = b >> 5, b & 0x1f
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

    def b64u(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    libcrypto = ctypes.CDLL(LIBCRYPTO_PATH)
    libcrypto.EVP_PKEY_new_raw_private_key.argtypes = [
        ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t
    ]
    libcrypto.EVP_PKEY_new_raw_private_key.restype = ctypes.c_void_p
    libcrypto.EVP_MD_CTX_new.restype = ctypes.c_void_p
    libcrypto.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
    libcrypto.EVP_DigestSignInit.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
    ]
    libcrypto.EVP_DigestSignInit.restype = ctypes.c_int
    libcrypto.EVP_DigestSign.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_char_p, ctypes.c_size_t
    ]
    libcrypto.EVP_DigestSign.restype = ctypes.c_int

    EVP_PKEY_ED25519 = 1087

    class FastEd25519Signer:
        def __init__(self, seed32: bytes):
            self._pkey = libcrypto.EVP_PKEY_new_raw_private_key(
                EVP_PKEY_ED25519, None, seed32, len(seed32)
            )
            assert self._pkey, "EVP_PKEY_new_raw_private_key failed"
            self._local = threading.local()

        def sign(self, msg: bytes) -> bytes:
            ctx = getattr(self._local, "ctx", None)
            if ctx is None:
                ctx = libcrypto.EVP_MD_CTX_new()
                self._local.ctx = ctx
            assert libcrypto.EVP_DigestSignInit(ctx, None, None, None, self._pkey) == 1
            sig = ctypes.create_string_buffer(64)
            sig_len = ctypes.c_size_t(64)
            assert libcrypto.EVP_DigestSign(ctx, sig, ctypes.byref(sig_len), msg, len(msg)) == 1
            return sig.raw[:sig_len.value]

    # ---- Initialize shared store, keys, and admin token bundle ----
    init_res = json.loads(
        subprocess.check_output(
            [f"{TERRANE_BIN}/terrane", "init", "--store", f"file://{STORE_DIR}", "--json"],
            text=True,
        )
    )
    issuer_key = KEYS_DIR / "issuer.key"
    issuer_key.write_bytes(bytes(range(1, 33)))
    os.chmod(issuer_key, 0o600)
    ISSUER_PUB = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"

    admin_bundle = KEYS_DIR / "admin.bundle"
    subprocess.run(
        [
            f"{TERRANE_BIN}/terrane", "token", "issue",
            "--domain", "public",
            "--subject", "ha-admin",
            "--grant", "**=read,fork,commit,tag,admin",
            "--grant", "wal/ha-writer=commit",
            "--claim", "writer_id=ha-writer",
            "--expires", str(int(time.time()) + 7200),
            "--key", str(issuer_key),
            "--output", str(admin_bundle),
            "--json",
        ],
        check=True,
        capture_output=True,
    )

    bundle_arr, _ = cbor_decode_at(admin_bundle.read_bytes(), 0)
    token_cbor_bytes, holder_seed = bundle_arr[0], bundle_arr[1]
    token_arr, _ = cbor_decode_at(token_cbor_bytes, 0)
    root_sig = token_arr[1]
    AUTH_HDR_VAL = "Terrane " + b64u(token_cbor_bytes)
    signer = FastEd25519Signer(holder_seed)

    HAS_BODY = cbor_encode([])
    HAS_BODY_SHA256 = hashlib.sha256(HAS_BODY).digest()
    REQ_CBOR_PUBLIC_READ = [0, 0, 0]

    def make_has_proof(ts: int, nonce16: bytes) -> str:
        msg = b"terrane-request-v1\x00" + cbor_encode([
            root_sig,
            REQ_CBOR_PUBLIC_READ,
            "POST",
            "/v1/public/has",
            HAS_BODY_SHA256,
            ts,
            nonce16,
        ])
        sig = signer.sign(msg)
        return b64u(cbor_encode([ts, nonce16, sig]))

    bearer_file = WORK / "bearer.json"
    bearer_file.write_text(
        json.dumps([
            {
                "token": "ha-bearer-token",
                "subject": "ha-client",
                "domain": "public",
                "surfaces": ["oci", "nix"],
                "read": True,
                "commit": True,
            }
        ])
    )
    os.chmod(bearer_file, 0o600)

    def write_replica_cfg(path, port):
        path.write_text(
            textwrap.dedent(
                f"""
                issuers = ["{ISSUER_PUB}"]
                ipcDir = "{WORK}/ipc-{port}"

                [[tiers]]
                kind = "directory"
                location = "file://{STORE_DIR}"
                home = true

                [[exposures]]
                surface = "oci"
                domain = "public"
                view = "heads/surface/oci"
                endpoint = "http://127.0.0.1:{port}/oci"
                reader = "following"
                writer = "manual"
                tokenFile = "{admin_bundle}"

                [[exposures]]
                surface = "nix"
                domain = "public"
                view = "heads/surface/nix"
                endpoint = "http://127.0.0.1:{port}/nix"
                reader = "following"
                writer = "manual"
                tokenFile = "{admin_bundle}"

                [gateway]
                address = "127.0.0.1:{port}"
                publicUrl = "http://127.0.0.1:{port}"
                stagingDir = "{STAGING_DIR}"
                surfaceBearerTokens = "{bearer_file}"
                maxPack = 67108864
                maxConcurrentConnections = 2048
                http1HeaderReadTimeoutSecs = 3
                """
            ).lstrip()
        )

    cfg1 = WORK / "replica1.toml"
    cfg2 = WORK / "replica2.toml"
    write_replica_cfg(cfg1, 18601)
    write_replica_cfg(cfg2, 18602)

    gw_env = os.environ.copy()
    gw_env["TERRANE_REFRESH_INTERVAL_SECS"] = "1"

    log1 = WORK / "replica1.log"
    log2 = WORK / "replica2.log"
    proc1 = subprocess.Popen(
        [f"{TERRANE_BIN}/terraned", "--config", str(cfg1)],
        env=gw_env,
        stdout=open(log1, "wb"),
        stderr=subprocess.STDOUT,
    )
    proc2 = subprocess.Popen(
        [f"{TERRANE_BIN}/terraned", "--config", str(cfg2)],
        env=gw_env,
        stdout=open(log2, "wb"),
        stderr=subprocess.STDOUT,
    )

    def wait_ready(port, proc, log_path):
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError(f"terraned:{port} exited:\n{log_path.read_text()}")
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2) as r:
                    if r.status == 200:
                        return
            except Exception:
                pass
            time.sleep(0.1)
        raise RuntimeError(f"terraned:{port} not ready:\n{log_path.read_text()}")

    def stop_proc(proc):
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    try:
        wait_ready(18601, proc1, log1)
        wait_ready(18602, proc2, log2)
        print("HA_RESILIENCE both terraned replicas ready", flush=True)

        # Sanity-check our in-process Ed25519 Terrane-Proof signer against replica-1.
        conn_chk = http.client.HTTPConnection("127.0.0.1", 18601, timeout=10)
        proof0 = make_has_proof(int(time.time()), os.urandom(16))
        conn_chk.request(
            "POST", "/v1/public/has", body=HAS_BODY,
            headers={
                "Authorization": AUTH_HDR_VAL,
                "Terrane-Proof": proof0,
                "Content-Type": "application/cbor",
            },
        )
        r0 = conn_chk.getresponse()
        r0.read()
        assert r0.status == 200, f"Terrane-Proof check failed: {r0.status}"
        conn_chk.close()

        # =====================================================================
        # TEST 1: 1,200 concurrent idle keep-alive + slowloris sockets
        # =====================================================================
        slowloris_socks = []
        keepalive_socks = []
        try:
            for _ in range(600):
                s = socket.create_connection(("127.0.0.1", 18601), timeout=5)
                # >= 24 bytes so hyper auto-detector enters HTTP/1.1 header_read_timeout path
                s.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ")
                slowloris_socks.append(s)

            for _ in range(600):
                s = socket.create_connection(("127.0.0.1", 18601), timeout=5)
                s.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")
                resp = s.recv(1024)
                assert b"200 OK" in resp, resp[:80]
                keepalive_socks.append(s)

            assert len(slowloris_socks) + len(keepalive_socks) == 1200

            # While all 1,200 sockets are open simultaneously, drive 50 healthy requests!
            latencies = []
            for _ in range(50):
                t0 = time.monotonic()
                c = http.client.HTTPConnection("127.0.0.1", 18601, timeout=5)
                c.request(
                    "POST", "/v1/public/has", body=HAS_BODY,
                    headers={
                        "Authorization": AUTH_HDR_VAL,
                        "Terrane-Proof": make_has_proof(int(time.time()), os.urandom(16)),
                        "Content-Type": "application/cbor",
                    },
                )
                r = c.getresponse()
                r.read()
                assert r.status == 200, r.status
                c.close()
                latencies.append((time.monotonic() - t0) * 1000.0)
            latencies.sort()
            p95_ms = latencies[int(len(latencies) * 0.95)]
            print(f"HA_1200_SOCKETS 50 healthy reqs OK under 1200 open sockets: p95={p95_ms:.1f}ms", flush=True)
            assert p95_ms < 500.0, f"healthy traffic wedged under 1200 sockets: p95={p95_ms}ms"

            # Wait past http1HeaderReadTimeoutSecs=3 and verify slowloris sockets were reaped!
            time.sleep(4.2)
            reaped = 0
            for s in slowloris_socks[:50]:
                s.settimeout(0.2)
                try:
                    data = s.recv(64)
                    if data == b"" or b"408" in data or b"400" in data:
                        reaped += 1
                except (ConnectionResetError, BrokenPipeError):
                    reaped += 1
                except TimeoutError:
                    pass
            print(f"HA_SLOWLORIS_REAPED {reaped}/50 sampled slowloris sockets closed", flush=True)
            assert reaped >= 45, f"expected slowloris sockets to be reaped, got {reaped}/50"
        finally:
            for s in slowloris_socks + keepalive_socks:
                try:
                    s.close()
                except Exception:
                    pass

        # =====================================================================
        # TEST 2: > 500 req/s authenticated traffic + concurrent reads while
        #         slow uploads are simultaneously in flight
        # =====================================================================
        slow_stop = threading.Event()
        slow_errors = []

        def slow_upload_worker(idx):
            try:
                c = http.client.HTTPConnection("127.0.0.1", 18601, timeout=30)
                c.request(
                    "POST", "/v2/slow/repo/blobs/uploads/",
                    headers={"Authorization": "Bearer ha-bearer-token"},
                )
                r = c.getresponse()
                r.read()
                assert r.status == 202, r.status
                loc = r.getheader("Location")
                c.close()

                # Drip 64 KiB slowly in 2 KiB chunks over ~2.5s while high-RPS traffic runs!
                sock = socket.create_connection(("127.0.0.1", 18601), timeout=30)
                total_len = 64 * 1024
                hdr = (
                    f"PATCH {loc} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:18601\r\n"
                    f"Authorization: Bearer ha-bearer-token\r\n"
                    f"Content-Range: 0-{total_len - 1}\r\n"
                    f"Content-Length: {total_len}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                sock.sendall(hdr)
                sent = 0
                while sent < total_len:
                    chunk = b"S" * 2048
                    sock.sendall(chunk)
                    sent += len(chunk)
                    time.sleep(0.05)
                resp = sock.recv(1024)
                sock.close()
                assert b"202" in resp, f"slow upload {idx} failed: {resp[:80]}"
            except Exception as exc:
                slow_errors.append(f"slow-{idx}: {exc!r}")

        slow_threads = [threading.Thread(target=slow_upload_worker, args=(i,)) for i in range(4)]
        for t in slow_threads:
            t.start()
        time.sleep(0.2)  # Ensure slow uploads are actively streaming in flight!

        NUM_WORKERS = 12
        REQS_PER_WORKER = 250  # 3,000 authenticated requests total!
        auth_errors = []
        auth_count = [0]
        auth_lock = threading.Lock()

        def auth_rps_worker(wid):
            try:
                conn = http.client.HTTPConnection("127.0.0.1", 18601, timeout=15)
                base_ts = int(time.time())
                local_ok = 0
                for seq in range(REQS_PER_WORKER):
                    nonce = struct.pack("<QQ", (wid << 32) | seq, 0xCAFEBABE12345678)
                    proof = make_has_proof(base_ts, nonce)
                    conn.request(
                        "POST", "/v1/public/has", body=HAS_BODY,
                        headers={
                            "Authorization": AUTH_HDR_VAL,
                            "Terrane-Proof": proof,
                            "Content-Type": "application/cbor",
                            "Connection": "keep-alive",
                        },
                    )
                    r = conn.getresponse()
                    r.read()
                    assert r.status == 200, (wid, seq, r.status)
                    local_ok += 1
                conn.close()
                with auth_lock:
                    auth_count[0] += local_ok
            except Exception as exc:
                auth_errors.append(f"worker-{wid}: {exc!r}")

        t_start = time.monotonic()
        workers = [threading.Thread(target=auth_rps_worker, args=(w,)) for w in range(NUM_WORKERS)]
        for w in workers:
            w.start()
        for w in workers:
            w.join()
        elapsed = time.monotonic() - t_start
        for t in slow_threads:
            t.join()

        assert not auth_errors, auth_errors[:5]
        assert not slow_errors, slow_errors
        rps = auth_count[0] / elapsed
        print(
            f"HA_THROUGHPUT {auth_count[0]} authenticated Terrane-Proof reqs in {elapsed:.2f}s "
            f"= {rps:.1f} req/s (with 4 slow uploads in flight)",
            flush=True,
        )
        assert rps > 500.0, f"authenticated throughput {rps:.1f} req/s <= 500 req/s"

        # =====================================================================
        # TEST 3: 2 terraned replicas behind strict round-robin proxy
        # =====================================================================
        rr_lock = threading.Lock()
        rr_idx = [0]
        rr_hits = {18601: 0, 18602: 0}
        BACKENDS = [18601, 18602]

        class RoundRobinProxyHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _forward(self):
                with rr_lock:
                    backend = BACKENDS[rr_idx[0] % 2]
                    rr_idx[0] += 1
                    rr_hits[backend] += 1
                cl = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(cl) if cl > 0 else b""
                fwd_hdrs = {
                    k: v for k, v in self.headers.items()
                    if k.lower() not in ("host", "connection")
                }
                fwd_hdrs["Connection"] = "close"
                c = http.client.HTTPConnection("127.0.0.1", backend, timeout=30)
                c.request(self.command, self.path, body=body, headers=fwd_hdrs)
                resp = c.getresponse()
                resp_body = resp.read()
                self.send_response(resp.status, resp.reason)
                for k, v in resp.getheaders():
                    if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD" and resp_body:
                    self.wfile.write(resp_body)
                c.close()

            do_GET = _forward
            do_HEAD = _forward
            do_POST = _forward
            do_PUT = _forward
            do_PATCH = _forward
            do_DELETE = _forward

        class ThreadedProxy(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True

        proxy = ThreadedProxy(("127.0.0.1", 0), RoundRobinProxyHandler)
        proxy_port = proxy.server_address[1]
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            proxy_url = f"http://127.0.0.1:{proxy_port}"
            oci_hdrs = {"Authorization": "Bearer ha-bearer-token"}

            def p_req(path, method="GET", headers=None, body=None):
                req = urllib.request.Request(f"{proxy_url}{path}", data=body, headers=headers or {}, method=method)
                try:
                    with urllib.request.urlopen(req, timeout=30) as r:
                        return r.status, dict(r.headers.items()), r.read()
                except urllib.error.HTTPError as e:
                    return e.code, dict(e.headers.items()), e.read()

            # Multi-step OCI upload strictly alternating replica-1 -> replica-2 -> replica-1 -> replica-2!
            p1 = b"MULTI-REPLICA-PART-1-" * 400
            p2 = b"MULTI-REPLICA-PART-2-" * 400
            full_oci = p1 + p2
            full_dig = "sha256:" + hashlib.sha256(full_oci).hexdigest()

            st, hdrs, _ = p_req("/v2/ha/app/blobs/uploads/", method="POST", headers=oci_hdrs)  # replica-1
            assert st == 202, st
            uloc = {k.lower(): v for k, v in hdrs.items()}["location"]

            st, _, _ = p_req(
                uloc, method="PATCH",
                headers={**oci_hdrs, "Content-Range": f"0-{len(p1) - 1}"},
                body=p1,
            )  # replica-2!
            assert st == 202, f"cross-replica PATCH failed: {st}"

            st, _, _ = p_req(
                f"{uloc}?digest={full_dig}", method="PUT",
                headers={**oci_hdrs, "Content-Range": f"{len(p1)}-{len(full_oci) - 1}"},
                body=p2,
            )  # replica-1!
            assert st == 201, f"cross-replica PUT finalize failed: {st}"

            # Allow replica-2's 1s refresh loop to converge, then read through proxy (hits replica-2!)
            time.sleep(2.0)
            st, _, got = p_req(f"/v2/ha/app/blobs/{full_dig}", headers=oci_hdrs)  # replica-2!
            assert st == 200 and got == full_oci, (st, len(got))
            assert rr_hits[18601] >= 2 and rr_hits[18602] >= 2, rr_hits

            # Commit a signed tree directly to shared storage, wait for both replicas'
            # refresh_from_store, and verify BOTH replicas converge and report the new
            # commit digest via authenticated POST /v1/public/has!
            ha_src = WORK / "ha-commit-src"
            ha_src.mkdir(parents=True, exist_ok=True)
            (ha_src / "coherent.txt").write_text("multi-replica-coherence-ok\n")
            c_out = json.loads(
                subprocess.check_output(
                    [
                        f"{TERRANE_BIN}/terrane", "commit",
                        "--store", f"file://{STORE_DIR}",
                        "--token", str(admin_bundle),
                        "--ref", "heads/ha-coherence",
                        "--message", "ha-commit",
                        str(ha_src), "--json",
                    ],
                    text=True,
                )
            )
            expected_cid_bytes = bytes.fromhex(c_out["commit"].split(":", 1)[1])
            has_check_body = cbor_encode([expected_cid_bytes])
            has_check_sha = hashlib.sha256(has_check_body).digest()
            time.sleep(2.2)
            for port in (18601, 18602):
                req_path = "/v1/public/has"
                ts = int(time.time())
                nonce16 = os.urandom(16)
                msg = b"terrane-request-v1\x00" + cbor_encode([
                    root_sig,
                    REQ_CBOR_PUBLIC_READ,
                    "POST",
                    req_path,
                    has_check_sha,
                    ts,
                    nonce16,
                ])
                proof = b64u(cbor_encode([ts, nonce16, signer.sign(msg)]))
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{req_path}",
                    data=has_check_body,
                    headers={
                        "Authorization": AUTH_HDR_VAL,
                        "Terrane-Proof": proof,
                        "Content-Type": "application/cbor",
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=15) as r:
                    assert r.status == 200, (port, r.status)
                    has_resp, _ = cbor_decode_at(r.read(), 0)
                    assert has_resp == b"\x01", (port, has_resp)
            print(f"HA_MULTI_REPLICA round-robin staging + refresh convergence PASSED ({rr_hits})", flush=True)
        finally:
            proxy.shutdown()

        # =====================================================================
        # TEST 4: < 20 KiB deeply nested .nar.zst (600 levels > MAX_NAR_DEPTH=512)
        # =====================================================================
        NIX_B32 = "0123456789abcdfghijklmnpqrsvwxyz"

        def nix_base32(digest_bytes):
            n = len(digest_bytes)
            out_len = (n * 8 - 1) // 5 + 1
            out = []
            for i in range(out_len - 1, -1, -1):
                b = i * 5
                idx = b // 8
                shift = b % 8
                c = digest_bytes[idx] >> shift
                if idx + 1 < n:
                    c |= digest_bytes[idx + 1] << (8 - shift)
                out.append(NIX_B32[c & 0x1f])
            return "".join(out)

        def nar_str(b):
            pad = (8 - (len(b) % 8)) % 8
            return struct.pack("<Q", len(b)) + b + (b"\x00" * pad)

        DEPTH = 600  # strictly exceeds MAX_NAR_DEPTH = 512
        parts = [nar_str(b"nix-archive-1")]
        for _ in range(DEPTH):
            parts.extend([
                nar_str(b"("), nar_str(b"type"), nar_str(b"directory"),
                nar_str(b"entry"), nar_str(b"("), nar_str(b"name"), nar_str(b"d"),
                nar_str(b"node"),
            ])
        parts.extend([nar_str(b"("), nar_str(b"type"), nar_str(b"directory"), nar_str(b")")])
        for _ in range(DEPTH):
            parts.extend([nar_str(b")"), nar_str(b")")])
        deep_nar = b"".join(parts)

        deep_nar_p = WORK / "deep.nar"
        deep_zst_p = WORK / "deep.nar.zst"
        deep_nar_p.write_bytes(deep_nar)
        subprocess.run([ZSTD_BIN, "-q", "-f", "-19", "-o", str(deep_zst_p), str(deep_nar_p)], check=True)
        deep_zst = deep_zst_p.read_bytes()
        assert len(deep_zst) < 20 * 1024, f"expected < 20 KiB payload, got {len(deep_zst)}B"
        deep_b32 = nix_base32(hashlib.sha256(deep_zst).digest())

        pid_before = proc1.pid
        req = urllib.request.Request(
            f"http://127.0.0.1:18601/nar/{deep_b32}.nar.zst",
            data=deep_zst,
            headers={
                "Authorization": "Bearer ha-bearer-token",
                "Content-Type": "application/octet-stream",
            },
            method="PUT",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                nar_status = r.status
        except urllib.error.HTTPError as e:
            nar_status = e.code

        assert 400 <= nar_status < 500, f"expected clean HTTP 4xx for 600-deep NAR, got {nar_status}"
        assert proc1.poll() is None and proc1.pid == pid_before, "terraned crashed on deeply nested NAR!"
        with urllib.request.urlopen("http://127.0.0.1:18601/healthz", timeout=5) as r:
            assert r.status == 200
        print(
            f"HA_DEEP_NAR {len(deep_zst)}B ({DEPTH}-level) .nar.zst cleanly rejected with HTTP {nar_status}, "
            f"terraned PID {pid_before} alive & healthy!",
            flush=True,
        )
        print("TERRANE_HA_RESILIENCE_PASS", flush=True)
    finally:
        stop_proc(proc1)
        stop_proc(proc2)
    PY
  '';
}
