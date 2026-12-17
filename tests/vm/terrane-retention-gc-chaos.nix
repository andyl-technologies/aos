##! Headless Firecracker KVM qualification gate for retention, closure protection,
##! online sparse-pack repacking, and all 5 GC/compactor/S3 chaos scenarios
##! (`checks.vm.terrane-retention-gc-chaos`).
##!
##! Verifies:
##!   1. Payload-byte `quotaBytes` + `idle_ttl` eviction + online sparse-pack
##!      repacking (`--repack-threshold 0.40`) genuinely shrinks total store
##!      pack bytes on disk after two-mark `terrane-gc`.
##!   2. Cross-namespace `reapi-ac -> reapi-cas` and `nix` closure (`References:`)
##!      protection: referenced CAS blobs and older referenced Nix dependencies
##!      survive over-quota eviction while unreferenced entries are reclaimed.
##!   3. Chaos #1: Pinned `seq = 1` multi-manifest aging — unaged `seq = 1`
##!      blocks interior deletion of aged `seq = 2` (tail-only `min(seq)`).
##!   4. Chaos #2: Orphaned `seq = 1` manifest without companion `Snapshot` —
##!      `terrane-compact` recovers cleanly without bricking, and `terrane-gc`
##!      reclaims the orphan once aged past `grace`.
##!   5. Chaos #3: Unauthenticated / corrupt WAL with missing object digest —
##!      isolated by `terrane-compact` without wedging healthy writers and
##!      quarantined + deleted cleanly by `terrane-gc` without aborting GC.
##!   6. Chaos #4: Conditional-PUT post-commit retry simulation via a local
##!      S3-compatible HTTP proxy that commits `If-None-Match: *` and returns
##!      503 ServiceUnavailable — proving `S3Store` issues strictly 1 attempt
##!      (no silent SDK retry into false 412 `Taken`) and `terrane-compact`
##!      recovers cleanly on subsequent retry.
##!   7. Chaos #5: Concurrent `terrane-gc` executing while `terrane-compact`
##!      folds 8 live commits — vanishing historical manifests retried cleanly
##!      with zero data loss across all committed refs.
{
  testing,
  pkgs,
}:
testing.mkVMTest {
  name = "terrane-retention-gc-chaos";
  memory = 1536;
  extraWritableMiB = 1536;
  headlessVcpuCount = 2;
  timeout = 480;
  rootfsDeps = [
    pkgs.terrane
    pkgs.zstd
    pkgs.openssl
    pkgs.iproute2
    pkgs.curl
    pkgs.coreutils
    pkgs.python3
  ];
  testScript = ''
    set -eu

    ${pkgs.iproute2}/sbin/ip link set lo up

    ${pkgs.python3}/bin/python3 - <<'PY'
    import datetime
    import email.utils
    import hashlib
    import http.server
    import json
    import os
    import pathlib
    import shutil
    import signal
    import socket
    import socketserver
    import ssl
    import struct
    import subprocess
    import tempfile
    import textwrap
    import threading
    import time
    import urllib.error
    import urllib.parse
    import urllib.request
    import xml.sax.saxutils as xmlutils

    TERRANE_BIN = "${pkgs.terrane}/bin"
    ZSTD_BIN = "${pkgs.zstd}/bin/zstd"
    OPENSSL_BIN = "${pkgs.openssl}/bin/openssl"

    WORK = pathlib.Path("/var/work/terrane-chaos")
    TLS_DIR = WORK / "tls"
    KEYS_DIR = WORK / "keys"
    for d in (WORK, TLS_DIR, KEYS_DIR):
        d.mkdir(parents=True, exist_ok=True)

    # ---- Minimal HTTP/2 + HPACK + protobuf helpers for REAPI v2 over TLS ----
    HUFFMAN_CODES = [
        (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28),
        (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
        (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
        (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
        (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
        (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
        (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28),
        (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
        (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
        (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
        (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11),
        (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
        (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6),
        (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
        (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
        (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
        (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7),
        (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
        (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7),
        (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
        (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
        (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
        (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13),
        (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
        (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
        (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
        (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
        (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
        (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5),
        (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
        (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15),
        (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
    ]
    HUFF_TRIE = {}
    for sym, (code, nbits) in enumerate(HUFFMAN_CODES):
        node = HUFF_TRIE
        for shift in range(nbits - 1, -1, -1):
            node = node.setdefault((code >> shift) & 1, {})
        node["s"] = sym

    def huff_decode(data):
        out = bytearray()
        node = HUFF_TRIE
        for b in data:
            for shift in range(7, -1, -1):
                bit = (b >> shift) & 1
                if bit not in node:
                    return bytes(out)
                node = node[bit]
                if "s" in node:
                    out.append(node["s"])
                    node = HUFF_TRIE
        return bytes(out)

    def hpack_read_int(buf, idx, prefix_bits):
        mask = (1 << prefix_bits) - 1
        val = buf[idx] & mask
        idx += 1
        if val < mask:
            return val, idx
        m = 0
        while idx < len(buf):
            b = buf[idx]
            idx += 1
            val += (b & 0x7f) << m
            m += 7
            if (b & 0x80) == 0:
                break
        return val, idx

    def hpack_read_str(buf, idx):
        huff = (buf[idx] & 0x80) != 0
        ln, idx = hpack_read_int(buf, idx, 7)
        raw = buf[idx:idx + ln]
        idx += ln
        return (huff_decode(raw) if huff else raw).decode("utf-8", errors="replace"), idx

    STATIC_NAMES = {
        1: ":authority", 2: ":method", 3: ":method", 4: ":path", 5: ":path",
        6: ":scheme", 7: ":scheme", 8: ":status", 31: "content-type",
    }

    def hpack_decode_block(buf, dyn_table):
        headers = []
        idx = 0
        while idx < len(buf):
            b = buf[idx]
            if b & 0x80:
                i, idx = hpack_read_int(buf, idx, 7)
                if i == 8:
                    headers.append((":status", "200"))
                elif i > 61 and (i - 62) < len(dyn_table):
                    headers.append(dyn_table[i - 62])
            elif b & 0x40:
                i, idx = hpack_read_int(buf, idx, 6)
                if i == 0:
                    name, idx = hpack_read_str(buf, idx)
                elif i <= 61:
                    name = STATIC_NAMES.get(i, f"static-{i}")
                elif (i - 62) < len(dyn_table):
                    name = dyn_table[i - 62][0]
                else:
                    name = f"idx-{i}"
                val, idx = hpack_read_str(buf, idx)
                dyn_table.insert(0, (name, val))
                headers.append((name, val))
            elif b & 0x20:
                _, idx = hpack_read_int(buf, idx, 5)
            else:
                i, idx = hpack_read_int(buf, idx, 4)
                if i == 0:
                    name, idx = hpack_read_str(buf, idx)
                elif i <= 61:
                    name = STATIC_NAMES.get(i, f"static-{i}")
                elif (i - 62) < len(dyn_table):
                    name = dyn_table[i - 62][0]
                else:
                    name = f"idx-{i}"
                val, idx = hpack_read_str(buf, idx)
                headers.append((name, val))
        return headers

    def hpack_encode_int(val, prefix_bits, first_mask):
        max_v = (1 << prefix_bits) - 1
        if val < max_v:
            return bytes([first_mask | val])
        out = bytearray([first_mask | max_v])
        val -= max_v
        while val >= 128:
            out.append((val & 0x7f) | 0x80)
            val >>= 7
        out.append(val)
        return bytes(out)

    def hpack_lit(name, val):
        nb = name.encode("utf-8")
        vb = val.encode("utf-8")
        return b"\x00" + hpack_encode_int(len(nb), 7, 0) + nb + hpack_encode_int(len(vb), 7, 0) + vb

    def h2_frame(ftype, flags, stream_id, payload):
        ln = len(payload)
        return (
            bytes([(ln >> 16) & 0xff, (ln >> 8) & 0xff, ln & 0xff, ftype, flags])
            + struct.pack(">I", stream_id & 0x7fffffff)
            + payload
        )

    def recv_exact(sock, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise EOFError("unexpected EOF on h2 socket")
            buf.extend(chunk)
        return bytes(buf)

    def pb_varint(val):
        out = bytearray()
        while True:
            b = val & 0x7f
            val >>= 7
            if val:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    def pb_field_varint(field_num, val):
        return pb_varint((field_num << 3) | 0) + pb_varint(val)

    def pb_field_bytes(field_num, data):
        return pb_varint((field_num << 3) | 2) + pb_varint(len(data)) + data

    def pb_field_str(field_num, text):
        return pb_field_bytes(field_num, text.encode("utf-8"))

    def pb_parse(data):
        out = []
        idx = 0
        while idx < len(data):
            tag = 0
            shift = 0
            while True:
                b = data[idx]
                idx += 1
                tag |= (b & 0x7f) << shift
                shift += 7
                if not (b & 0x80):
                    break
            fnum = tag >> 3
            wtype = tag & 7
            if wtype == 0:
                val = 0
                shift = 0
                while True:
                    b = data[idx]
                    idx += 1
                    val |= (b & 0x7f) << shift
                    shift += 7
                    if not (b & 0x80):
                        break
                out.append((fnum, wtype, val))
            elif wtype == 2:
                ln = 0
                shift = 0
                while True:
                    b = data[idx]
                    idx += 1
                    ln |= (b & 0x7f) << shift
                    shift += 7
                    if not (b & 0x80):
                        break
                out.append((fnum, wtype, data[idx:idx + ln]))
                idx += ln
            else:
                raise ValueError(f"unsupported wire type {wtype}")
        return out

    def grpc_tls_call(port, ca_pem, path, proto_msgs, extra_headers=None):
        ctx = ssl.create_default_context(cafile=str(ca_pem))
        ctx.set_alpn_protocols(["h2"])
        raw = socket.create_connection(("127.0.0.1", port), timeout=30)
        sock = ctx.wrap_socket(raw, server_hostname="localhost")
        try:
            sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            sock.sendall(h2_frame(0x04, 0x00, 0, struct.pack(">HI", 0x04, 16 * 1024 * 1024)))
            sock.sendall(h2_frame(0x08, 0x00, 0, struct.pack(">I", 16 * 1024 * 1024)))
            hdr_block = b"".join([
                hpack_lit(":method", "POST"),
                hpack_lit(":scheme", "https"),
                hpack_lit(":path", path),
                hpack_lit(":authority", f"127.0.0.1:{port}"),
                hpack_lit("content-type", "application/grpc"),
                hpack_lit("te", "trailers"),
            ] + [hpack_lit(k.lower(), v) for (k, v) in (extra_headers or [])])
            sock.sendall(h2_frame(0x01, 0x04, 1, hdr_block))
            grpc_body = b"".join(struct.pack(">BI", 0, len(m)) + m for m in proto_msgs)
            conn_win = 65535
            stream_win = 65535
            dyn = []
            resp_data = bytearray()
            all_hdrs = {}
            server_done = False

            def process_one_frame():
                nonlocal conn_win, stream_win, server_done
                fh = recv_exact(sock, 9)
                flen = (fh[0] << 16) | (fh[1] << 8) | fh[2]
                ftype, fflags = fh[3], fh[4]
                sid = struct.unpack(">I", fh[5:9])[0] & 0x7fffffff
                payload = recv_exact(sock, flen) if flen else b""
                if ftype == 0x04 and not (fflags & 0x01):
                    for off in range(0, len(payload), 6):
                        if off + 6 <= len(payload):
                            s_id, s_val = struct.unpack(">HI", payload[off:off + 6])
                            if s_id == 0x04:
                                stream_win = s_val
                    sock.sendall(h2_frame(0x04, 0x01, 0, b""))
                elif ftype == 0x06 and not (fflags & 0x01):
                    sock.sendall(h2_frame(0x06, 0x01, 0, payload))
                elif ftype == 0x08:
                    inc = struct.unpack(">I", payload[:4])[0] & 0x7fffffff
                    if sid == 0:
                        conn_win += inc
                    elif sid == 1:
                        stream_win += inc
                elif sid == 1 and ftype == 0x01:
                    block = payload
                    if fflags & 0x08:
                        pad = block[0]
                        block = block[1:len(block) - pad]
                    if fflags & 0x20:
                        block = block[5:]
                    for k, v in hpack_decode_block(block, dyn):
                        all_hdrs[k.lower()] = v
                    if fflags & 0x01:
                        server_done = True
                elif sid == 1 and ftype == 0x00:
                    data = payload
                    if fflags & 0x08:
                        pad = data[0]
                        data = data[1:len(data) - pad]
                    resp_data.extend(data)
                    if flen:
                        sock.sendall(h2_frame(0x08, 0x00, 0, struct.pack(">I", flen)))
                        sock.sendall(h2_frame(0x08, 0x00, 1, struct.pack(">I", flen)))
                    if fflags & 0x01:
                        server_done = True
                elif ftype == 0x03 and sid == 1:
                    raise RuntimeError(f"RST_STREAM: {payload.hex()}")
                elif ftype == 0x07:
                    raise RuntimeError(f"GOAWAY: {payload.hex()}")

            # Consume initial server SETTINGS before streaming >64 KiB request bodies.
            process_one_frame()
            pos = 0
            if not grpc_body:
                sock.sendall(h2_frame(0x00, 0x01, 1, b""))
            else:
                while pos < len(grpc_body) and not server_done:
                    avail = min(conn_win, stream_win, 16384, len(grpc_body) - pos)
                    if avail <= 0:
                        process_one_frame()
                        continue
                    chunk = grpc_body[pos:pos + avail]
                    pos += avail
                    conn_win -= avail
                    stream_win -= avail
                    sock.sendall(h2_frame(0x00, 0x01 if pos == len(grpc_body) else 0x00, 1, chunk))

            while not server_done:
                process_one_frame()
            frames = []
            p = 0
            while p + 5 <= len(resp_data):
                _, ml = struct.unpack(">BI", resp_data[p:p + 5])
                p += 5
                frames.append(bytes(resp_data[p:p + ml]))
                p += ml
            return int(all_hdrs.get("grpc-status", "-1")), all_hdrs.get("grpc-message", ""), frames
        finally:
            sock.close()

    # ---- Nix NAR & base32 helpers ----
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

    def make_file_nar(contents: bytes) -> bytes:
        return b"".join([
            nar_str(b"nix-archive-1"),
            nar_str(b"("),
            nar_str(b"type"),
            nar_str(b"regular"),
            nar_str(b"contents"),
            nar_str(contents),
            nar_str(b")"),
        ])

    # ---- FsStore age-patching helper (updates both f_<leaf>.obj mtime and m_<leaf>.obj sidecar) ----
    def set_fs_object_time(obj_path: pathlib.Path, ts: int):
        os.utime(obj_path, (ts, ts))
        meta_path = obj_path.with_name("m_" + obj_path.name[2:])
        if meta_path.exists():
            raw = bytearray(meta_path.read_bytes())
            if len(raw) in (24, 56):
                raw[8:16] = struct.pack("<Q", ts)
                raw[16:24] = struct.pack("<Q", ts)
                meta_path.write_bytes(bytes(raw))
                os.utime(meta_path, (ts, ts))

    # ---- TLS PKI & Ed25519 keys ----
    ca_cnf = TLS_DIR / "ca.cnf"
    ca_cnf.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n"
        "[dn]\nCN=Terrane Chaos CA\n"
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

    issuer_key = KEYS_DIR / "issuer.key"
    snap_key = KEYS_DIR / "snapshot.key"
    ts_key = KEYS_DIR / "timestamp.key"
    issuer_key.write_bytes(bytes(range(1, 33)))
    snap_key.write_bytes(bytes(range(33, 65)))
    ts_key.write_bytes(bytes(range(65, 97)))
    for k in (issuer_key, snap_key, ts_key):
        os.chmod(k, 0o600)

    ISSUER_PUB = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
    SNAP_PUB = "e7f162a10bec559afea195e4dce84b69568d5d2cb0963eb446c0685e2b17f2f0"
    TS_PUB = "adc14011f82d1c56d956aa4f9d73d8858361a606048525e0d08c638dc75dd8c7"

    ssl_ctx = ssl.create_default_context(cafile=str(ca_pem))
    env_tls = os.environ.copy()
    env_tls["SSL_CERT_FILE"] = str(ca_pem)

    def http_req(url, method="GET", headers=None, body=None):
        req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(req, context=ssl_ctx, timeout=60) as resp:
                return resp.status, dict(resp.headers.items()), resp.read()
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers.items()), err.read()

    def issue_bundle(name, writer_id):
        out = KEYS_DIR / f"{name}.bundle"
        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane", "token", "issue",
                "--domain", "public",
                "--subject", name,
                "--grant", "**=read,fork,commit,tag,admin",
                "--grant", f"wal/{writer_id}=commit",
                "--claim", f"writer_id={writer_id}",
                "--expires", str(int(time.time()) + 7200),
                "--key", str(issuer_key),
                "--output", str(out),
                "--json",
            ],
            check=True,
            capture_output=True,
        )
        return out

    admin_bundle = issue_bundle("chaos-admin", "chaos-writer")
    bearer_file = WORK / "bearer.json"
    bearer_file.write_text(
        json.dumps([
            {
                "token": "chaos-bearer",
                "subject": "chaos-client",
                "domain": "public",
                "surfaces": ["reapi", "nix", "oci", "actions"],
                "read": True,
                "commit": True,
            }
        ])
    )
    os.chmod(bearer_file, 0o600)

    def write_cfg(path, store_url, cat_id, port, grace=2, reapi_quota=250000, nix_quota=320000, retention=120):
        path.write_text(
            textwrap.dedent(
                f"""
                issuers = ["{ISSUER_PUB}"]
                ipcDir = "{path.parent}/ipc-{port}"

                [[tiers]]
                kind = "directory"
                location = "{store_url}"
                home = true

                [[exposures]]
                surface = "reapi"
                domain = "public"
                view = "heads/surface/reapi"
                endpoint = "https://127.0.0.1:{port}/reapi"
                reader = "following"
                writer = "manual"
                tokenFile = "{admin_bundle}"
                retention = {retention}
                quotaBytes = {reapi_quota}

                [[exposures]]
                surface = "nix"
                domain = "public"
                view = "heads/surface/nix"
                endpoint = "https://127.0.0.1:{port}/nix"
                reader = "following"
                writer = "manual"
                tokenFile = "{admin_bundle}"
                retention = {retention}
                quotaBytes = {nix_quota}

                [timing]
                writerTtl = 1
                readerTtl = 1
                listLag = 0
                grace = {grace}
                variantTtl = {grace}

                [gateway]
                address = "127.0.0.1:{port}"
                publicUrl = "https://127.0.0.1:{port}"
                tlsCert = "{srv_pem}"
                tlsKey = "{srv_key}"
                surfaceBearerTokens = "{bearer_file}"
                maxPack = 67108864

                [catalog]
                catalogId = "{cat_id}"
                snapshotKeys = ["{SNAP_PUB}"]
                tsKeys = ["{TS_PUB}"]
                compactLeaseTerm = 2
                compactLeaseMargin = 1

                [compactor]
                holder = "chaos-compact"
                snapshotKeyFile = "{snap_key}"
                tsKeyFile = "{ts_key}"
                pollSeconds = 1
                timestampTtl = 120
                bloomBits = 4096

                [gc]
                holder = "chaos-gc"
                leaseTerm = 2
                leaseMargin = 1
                sweepSeconds = 1
                """
            ).lstrip()
        )

    def start_terraned(cfg_path, port):
        log_path = cfg_path.with_suffix(".gw.log")
        proc = subprocess.Popen(
            [f"{TERRANE_BIN}/terraned", "--config", str(cfg_path)],
            stdout=open(log_path, "wb"),
            stderr=subprocess.STDOUT,
        )
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError(f"terraned exited:\n{log_path.read_text()}")
            try:
                st, _, _ = http_req(f"https://127.0.0.1:{port}/healthz")
                if st == 200:
                    return proc
            except Exception:
                pass
            time.sleep(0.15)
        raise RuntimeError(f"terraned not ready:\n{log_path.read_text()}")

    def stop_proc(proc):
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    def run_compact(cfg_path, *extra):
        deadline = time.monotonic() + 10.0
        while True:
            res = subprocess.run(
                [f"{TERRANE_BIN}/terrane-compact", "--config", str(cfg_path), "--domain", "public", "--once", "--json", *extra],
                capture_output=True,
                text=True,
            )
            if res.returncode == 0:
                return json.loads(res.stdout)
            if "compaction lease for" in res.stderr and time.monotonic() < deadline:
                time.sleep(0.5)
                continue
            raise RuntimeError(f"terrane-compact failed ({res.returncode}):\n{res.stdout}\n{res.stderr}")

    def run_gc(cfg_path):
        deadline = time.monotonic() + 10.0
        while True:
            res = subprocess.run(
                [f"{TERRANE_BIN}/terrane-gc", "--config", str(cfg_path), "--once"],
                capture_output=True,
                text=True,
            )
            if res.returncode == 0:
                return res.stdout + res.stderr
            if "gc/lease is held by" in res.stderr and time.monotonic() < deadline:
                time.sleep(0.5)
                continue
            raise RuntimeError(f"terrane-gc failed ({res.returncode}):\n{res.stdout}\n{res.stderr}")

    def pack_bytes(store_root):
        packs = list((store_root / "objects" / "d_public").rglob("f_*.pack.obj"))
        return len(packs), sum(p.stat().st_size for p in packs)

    # =========================================================================
    # PART A: quota_bytes + idle_ttl + closure protection (REAPI & Nix) + sparse repack
    # =========================================================================
    ret_store = WORK / "ret-store"
    ret_init = json.loads(
        subprocess.check_output(
            [f"{TERRANE_BIN}/terrane", "init", "--store", f"file://{ret_store}", "--json"],
            text=True,
        )
    )
    ret_cfg = WORK / "ret.toml"
    write_cfg(ret_cfg, f"file://{ret_store}", ret_init["catalogId"], 18501, grace=2, reapi_quota=120000, nix_quota=320000, retention=120)

    gw = start_terraned(ret_cfg, 18501)
    try:
        # 1. REAPI: Upload 4 blobs in ONE BatchUpdateBlobs -> ONE fragmented WAL delta pack!
        #    Keep blob A (48 KiB) protected by an ActionResult, evict U1/U2/U3 (3 x 160 KiB = 480 KiB).
        blob_a = os.urandom(48 * 1024)
        blob_u1 = os.urandom(160 * 1024)
        blob_u2 = os.urandom(160 * 1024)
        blob_u3 = os.urandom(160 * 1024)

        def mk_digest_pb(b):
            return pb_field_str(1, hashlib.sha256(b).hexdigest()) + pb_field_varint(2, len(b))

        batch_req = pb_field_str(1, "public")
        for b in (blob_a, blob_u1, blob_u2, blob_u3):
            entry = pb_field_bytes(1, mk_digest_pb(b)) + pb_field_bytes(2, b)
            batch_req += pb_field_bytes(2, entry)
        st, msg, _ = grpc_tls_call(
            18501, ca_pem,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
            [batch_req],
            extra_headers=[("authorization", "Bearer chaos-bearer")],
        )
        assert st == 0, f"BatchUpdateBlobs failed: {st} {msg}"

        # ActionResult references blob_a as output_file (protects blob_a from quota eviction!).
        ac_key_dig = pb_field_str(1, hashlib.sha256(b"chaos-ac-action").hexdigest()) + pb_field_varint(2, 16)
        out_file = pb_field_str(1, "out/protected.bin") + pb_field_bytes(2, mk_digest_pb(blob_a))
        ar_proto = pb_field_bytes(2, out_file)
        upd_ar = (
            pb_field_str(1, "public")
            + pb_field_bytes(2, ac_key_dig)
            + pb_field_bytes(3, ar_proto)
            + pb_field_varint(5, 1)
        )
        st, msg, _ = grpc_tls_call(
            18501, ca_pem,
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
            [upd_ar],
            extra_headers=[("authorization", "Bearer chaos-bearer")],
        )
        assert st == 0, f"UpdateActionResult failed: {st} {msg}"

        # 2. Nix closure protection: upload older dep D (110 KiB), unreferenced X1 & X2 (160 KiB each),
        #    and newer root R (110 KiB) referencing D! Total 540 KiB > 320 KiB nix_quota.
        def put_nix(store_hash, name, payload, refs=""):
            nar = make_file_nar(payload)
            nar_b32 = nix_base32(hashlib.sha256(nar).digest())
            tmp_nar = WORK / f"{name}.nar"
            tmp_zst = WORK / f"{name}.nar.zst"
            tmp_nar.write_bytes(nar)
            subprocess.run([ZSTD_BIN, "-q", "-f", "-o", str(tmp_zst), str(tmp_nar)], check=True)
            zst_bytes = tmp_zst.read_bytes()
            zst_b32 = nix_base32(hashlib.sha256(zst_bytes).digest())
            tmp_nar.unlink()
            tmp_zst.unlink()
            st_nar, _, b_nar = http_req(
                f"https://127.0.0.1:18501/nar/{zst_b32}.nar.zst",
                method="PUT",
                headers={"Authorization": "Bearer chaos-bearer", "Content-Type": "application/octet-stream"},
                body=zst_bytes,
            )
            assert st_nar in (200, 201), (name, st_nar, b_nar)
            ref_line = f"References: {refs}\n" if refs else "References:\n"
            ni = (
                f"StorePath: /nix/store/{store_hash}-{name}\n"
                f"URL: nar/{zst_b32}.nar.zst\n"
                "Compression: zstd\n"
                f"FileHash: sha256:{zst_b32}\n"
                f"FileSize: {len(zst_bytes)}\n"
                f"NarHash: sha256:{nar_b32}\n"
                f"NarSize: {len(nar)}\n"
                + ref_line
            ).encode("utf-8")
            st_ni, _, b_ni = http_req(
                f"https://127.0.0.1:18501/{store_hash}.narinfo",
                method="PUT",
                headers={"Authorization": "Bearer chaos-bearer", "Content-Type": "text/x-nix-narinfo"},
                body=ni,
            )
            assert st_ni in (200, 201), (name, st_ni, b_ni)
            return f"{store_hash}-{name}", zst_b32

        nix_d_hash = "11111111111111111111111111111111"
        nix_x1_hash = "22222222222222222222222222222222"
        nix_x2_hash = "33333333333333333333333333333333"
        nix_r_hash = "44444444444444444444444444444444"

        dep_base, _ = put_nix(nix_d_hash, "dep-leaf", os.urandom(110 * 1024))
        time.sleep(1.1)
        put_nix(nix_x1_hash, "unreferenced-1", os.urandom(160 * 1024))
        time.sleep(0.1)
        put_nix(nix_x2_hash, "unreferenced-2", os.urandom(160 * 1024))
        time.sleep(1.1)
        put_nix(nix_r_hash, "root-pkg", os.urandom(110 * 1024), refs=dep_base)
    finally:
        stop_proc(gw)

    before_cnt, before_bytes = pack_bytes(ret_store)
    print(f"CHAOS_RETENTION before: packs={before_cnt} bytes={before_bytes}", flush=True)
    assert before_bytes > 900 * 1024, (before_cnt, before_bytes)

    # Compact with retention + online sparse-pack repacking (--repack-threshold 0.40)!
    c_rep = run_compact(
        ret_cfg,
        "--retention-interval-secs", "0",
        "--repack-threshold", "0.40",
        "--repack-interval-secs", "0",
    )
    print(f"CHAOS_RETENTION compact1: {c_rep}", flush=True)
    assert c_rep["compacted"] is True, c_rep
    assert c_rep["variantsEvicted"] >= 5, f"expected >= 5 evicted variants (U1..U3, X1..X2), got {c_rep}"
    assert c_rep.get("sparsePacksRepacked", 0) >= 1, f"expected sparse pack repacked: {c_rep}"
    assert c_rep.get("repackPacksCreated", 0) >= 1, f"expected repack consolidated pack created: {c_rep}"

    # Two-mark GC past grace=2s:
    #   cycle 1: deletes the 6 folded WAL segments
    #   cycle 2: tombstones the 5 now-unreferenced evicted/fragmented packs
    #   cycle 3: physically deletes the tombstoned packs past grace=2s
    time.sleep(2.5)
    run_gc(ret_cfg)
    time.sleep(2.5)
    run_gc(ret_cfg)
    time.sleep(2.5)
    run_gc(ret_cfg)

    after_cnt, after_bytes = pack_bytes(ret_store)
    print(f"CHAOS_RETENTION after repack+GC: packs={after_cnt} bytes={after_bytes}", flush=True)
    assert after_bytes < int(before_bytes * 0.55), (before_bytes, after_bytes)

    # Verify protected closures survived on restarted terraned while unreferenced entries are gone!
    gw = start_terraned(ret_cfg, 18501)
    try:
        # Protected REAPI ActionResult + blob A must still be readable.
        get_ar_req = pb_field_str(1, "public") + pb_field_bytes(2, ac_key_dig)
        st, msg, _ = grpc_tls_call(
            18501, ca_pem,
            "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
            [get_ar_req],
        )
        assert st == 0, f"protected ActionResult vanished: {st} {msg}"

        read_a = pb_field_str(1, "public") + pb_field_bytes(2, mk_digest_pb(blob_a))
        st, msg, frames = grpc_tls_call(
            18501, ca_pem,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
            [read_a],
        )
        assert st == 0 and frames, (st, msg)
        resp_entry = dict((k, v) for k, _, v in pb_parse(frames[0])).get(1, b"")
        entry_fields = dict((k, v) for k, _, v in pb_parse(resp_entry))
        assert entry_fields.get(2) == blob_a, "protected REAPI CAS blob A corrupted or missing"

        # Evicted unreferenced blob U1 must return NOT_FOUND (status code 5 inside BatchReadBlobsResponse).
        read_u1 = pb_field_str(1, "public") + pb_field_bytes(2, mk_digest_pb(blob_u1))
        st, _, frames_u1 = grpc_tls_call(
            18501, ca_pem,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
            [read_u1],
        )
        assert st == 0 and frames_u1
        u1_entry = dict((k, v) for k, _, v in pb_parse(frames_u1[0])).get(1, b"")
        u1_status_pb = dict((k, v) for k, _, v in pb_parse(u1_entry)).get(3, b"")
        u1_code = dict((k, v) for k, _, v in pb_parse(u1_status_pb)).get(1, 0)
        assert u1_code == 5, f"expected evicted U1 NOT_FOUND (5), got {u1_code}"

        # Protected Nix root R AND its older dependency D must both survive; unreferenced X1 evicted!
        st_r, _, _ = http_req(f"https://127.0.0.1:18501/{nix_r_hash}.narinfo")
        st_d, _, _ = http_req(f"https://127.0.0.1:18501/{nix_d_hash}.narinfo")
        st_x1, _, _ = http_req(f"https://127.0.0.1:18501/{nix_x1_hash}.narinfo")
        assert st_r == 200 and st_d == 200, (st_r, st_d)
        assert st_x1 == 404, f"expected evicted Nix X1 404, got {st_x1}"
    finally:
        stop_proc(gw)

    # Also verify idle_ttl eviction (--age 1 after 2s sleep) evicts the remaining idle cache entries!
    time.sleep(2.2)
    c_idle = run_compact(ret_cfg, "--retention-interval-secs", "0", "--age", "1")
    assert c_idle["variantsEvicted"] >= 2, f"expected idle_ttl eviction, got {c_idle}"
    time.sleep(2.5)
    run_gc(ret_cfg)
    time.sleep(2.5)
    run_gc(ret_cfg)
    idle_cnt, idle_bytes = pack_bytes(ret_store)
    print(f"CHAOS_RETENTION after idle_ttl+GC: packs={idle_cnt} bytes={idle_bytes}", flush=True)
    assert idle_bytes < after_bytes, (after_bytes, idle_bytes)
    print("CHAOS_PART_A retention + closure protection + sparse repack PASSED", flush=True)

    # =========================================================================
    # PART B (Chaos #1): Pinned seq = 1 multi-manifest aging (tail-only min(seq))
    # =========================================================================
    c1_store = WORK / "chaos1-store"
    c1_init = json.loads(
        subprocess.check_output(
            [f"{TERRANE_BIN}/terrane", "init", "--store", f"file://{c1_store}", "--json"],
            text=True,
        )
    )
    c1_cfg = WORK / "chaos1.toml"
    write_cfg(c1_cfg, f"file://{c1_store}", c1_init["catalogId"], 18502, grace=2)
    # Use a single continuous terrane-compact daemon with a 60s lease so seq=1, 2, 3
    # all share the same accepted max_epoch=1 (testing accepted tail-only min(seq)!).
    c1_cfg.write_text(
        c1_cfg.read_text()
        .replace("compactLeaseTerm = 2", "compactLeaseTerm = 60")
        .replace("compactLeaseMargin = 1", "compactLeaseMargin = 5")
    )

    m_dir = c1_store / "objects" / "d_public" / "d_manifests"
    s_dir = c1_store / "objects" / "d_public" / "d_provenance" / "d_snapshots"
    c1_compact_log = WORK / "chaos1-compact.log"
    c1_compact_proc = subprocess.Popen(
        [f"{TERRANE_BIN}/terrane-compact", "--config", str(c1_cfg), "--domain", "public"],
        stdout=open(c1_compact_log, "wb"),
        stderr=subprocess.STDOUT,
    )
    try:
        for seq_i in range(1, 4):
            src = WORK / f"c1-src-{seq_i}"
            src.mkdir(parents=True, exist_ok=True)
            (src / "v.txt").write_text(f"manifest-seq-{seq_i}\n")
            subprocess.run(
                [
                    f"{TERRANE_BIN}/terrane", "commit",
                    "--store", f"file://{c1_store}", "--token", str(admin_bundle),
                    "--ref", "heads/main", "--message", f"c1-{seq_i}", str(src), "--json",
                ],
                check=True,
                capture_output=True,
            )
            deadline = time.monotonic() + 20.0
            while len(list(m_dir.glob("f_*.manifest.obj"))) < seq_i or len(list(s_dir.glob("f_*.cbor.obj"))) < seq_i:
                if c1_compact_proc.poll() is not None:
                    raise RuntimeError(f"c1 terrane-compact exited early:\n{c1_compact_log.read_text()}")
                assert time.monotonic() < deadline, f"timed out waiting for seq={seq_i}:\n{c1_compact_log.read_text()}"
                time.sleep(0.25)
    finally:
        stop_proc(c1_compact_proc)

    manifests = sorted(m_dir.glob("f_*.manifest.obj"))
    assert len(manifests) == 3, manifests
    m_seq1, m_seq2, m_seq3 = manifests[0], manifests[1], manifests[2]
    snaps = sorted(s_dir.glob("f_*.cbor.obj"))
    assert len(snaps) == 3, snaps

    now_t = int(time.time())
    # Pin seq=1 as YOUNG (+300s), age seq=2 and seq=3 to OLD (-300s) so seq=2 WOULD
    # be superseded-past-grace except that unaged seq=1 blocks interior deletion!
    set_fs_object_time(m_seq1, now_t + 300)
    set_fs_object_time(snaps[0], now_t + 300)
    set_fs_object_time(m_seq2, now_t - 300)
    set_fs_object_time(snaps[1], now_t - 300)
    set_fs_object_time(m_seq3, now_t - 300)
    set_fs_object_time(snaps[2], now_t - 300)

    run_gc(c1_cfg)
    run_gc(c1_cfg)
    # Interior deletion of seq=2 MUST be blocked while seq=1 is unaged!
    assert m_seq1.exists() and m_seq2.exists() and m_seq3.exists(), (
        "GC violated tail-only min(seq) deletion invariant!",
        [p.name for p in m_dir.glob("f_*.manifest.obj")],
    )

    # Now age seq=1 past grace -> tail-only deletion cleans up seq=1 and seq=2 while keeping seq=3!
    set_fs_object_time(m_seq1, now_t - 300)
    set_fs_object_time(snaps[0], now_t - 300)
    run_gc(c1_cfg)
    # Age any meta tombstones so second mark deletes cleanly.
    for tomb in (c1_store / "objects" / "d_gc").rglob("f_*.obj"):
        set_fs_object_time(tomb, now_t - 300)
    run_gc(c1_cfg)
    assert not m_seq1.exists() and m_seq3.exists(), [p.name for p in m_dir.glob("f_*.manifest.obj")]
    print("CHAOS_1 pinned seq=1 tail-only manifest aging PASSED", flush=True)

    # =========================================================================
    # PART C (Chaos #2): Orphaned seq = 1 manifest without companion Snapshot
    # =========================================================================
    c2_store = WORK / "chaos2-store"
    c2_init = json.loads(
        subprocess.check_output(
            [f"{TERRANE_BIN}/terrane", "init", "--store", f"file://{c2_store}", "--json"],
            text=True,
        )
    )
    c2_cfg = WORK / "chaos2.toml"
    write_cfg(c2_cfg, f"file://{c2_store}", c2_init["catalogId"], 18503, grace=2)

    # Simulate a real mid-publish crash: produce a real seq=1 manifest with its
    # shards + hotcache in c2_store, then remove its companion Snapshot so seq=1
    # is orphaned without a Snapshot!
    c2_seed = WORK / "c2-seed"
    c2_seed.mkdir(parents=True, exist_ok=True)
    (c2_seed / "seed.txt").write_text("before-orphan-crash\n")
    subprocess.run(
        [
            f"{TERRANE_BIN}/terrane", "commit",
            "--store", f"file://{c2_store}", "--token", str(admin_bundle),
            "--ref", "heads/seed", "--message", "seed-for-orphan", str(c2_seed), "--json",
        ],
        check=True,
        capture_output=True,
    )
    seed_rep = run_compact(c2_cfg)
    assert seed_rep["compacted"] is True, seed_rep
    c2_m_dir = c2_store / "objects" / "d_public" / "d_manifests"
    c2_s_dir = c2_store / "objects" / "d_public" / "d_provenance" / "d_snapshots"
    c2_manifests = sorted(c2_m_dir.glob("f_*.manifest.obj"))
    assert len(c2_manifests) == 1, c2_manifests
    orphan_m = c2_manifests[0]
    for s in c2_s_dir.glob("f_*.cbor.obj"):
        s.unlink()
    assert not list(c2_s_dir.glob("f_*.cbor.obj"))

    c2_src = WORK / "c2-src"
    c2_src.mkdir(parents=True, exist_ok=True)
    (c2_src / "ok.txt").write_text("survived-orphan-seq1\n")
    subprocess.run(
        [
            f"{TERRANE_BIN}/terrane", "commit",
            "--store", f"file://{c2_store}", "--token", str(admin_bundle),
            "--ref", "heads/main", "--message", "after-orphan", str(c2_src), "--json",
        ],
        check=True,
        capture_output=True,
    )
    # Compactor MUST NOT brick on orphaned snapshot-less seq=1!
    c2_rep = run_compact(c2_cfg)
    assert c2_rep["compacted"] is True, c2_rep

    # Age orphaned seq=1 manifest past grace and verify GC cleans it up safely.
    set_fs_object_time(orphan_m, int(time.time()) - 300)
    run_gc(c2_cfg)
    for tomb in (c2_store / "objects" / "d_gc").rglob("f_*.obj"):
        set_fs_object_time(tomb, int(time.time()) - 300)
    run_gc(c2_cfg)
    assert not orphan_m.exists(), "aged orphaned seq=1 manifest was not cleaned up by GC"

    c2_out = WORK / "c2-out"
    subprocess.run(
        [
            f"{TERRANE_BIN}/terrane", "checkout",
            "--store", f"file://{c2_store}", "heads/main", str(c2_out),
        ],
        check=True,
    )
    assert (c2_out / "ok.txt").read_text() == "survived-orphan-seq1\n"
    print("CHAOS_2 orphaned snapshot-less seq=1 recovery + GC cleanup PASSED", flush=True)

    # =========================================================================
    # PART D (Chaos #3): Unauthenticated / corrupt WAL quarantined cleanly
    # =========================================================================
    c3_store = WORK / "chaos3-store"
    c3_init = json.loads(
        subprocess.check_output(
            [f"{TERRANE_BIN}/terrane", "init", "--store", f"file://{c3_store}", "--json"],
            text=True,
        )
    )
    c3_cfg = WORK / "chaos3.toml"
    write_cfg(c3_cfg, f"file://{c3_store}", c3_init["catalogId"], 18504, grace=2)

    good_bundle = issue_bundle("good-writer", "good-writer")
    c3_src1 = WORK / "c3-src1"
    c3_src1.mkdir(parents=True, exist_ok=True)
    (c3_src1 / "good.txt").write_text("good-v1\n")
    subprocess.run(
        [
            f"{TERRANE_BIN}/terrane", "commit",
            "--store", f"file://{c3_store}", "--token", str(good_bundle),
            "--ref", "heads/main", "--message", "good-v1", str(c3_src1), "--json",
        ],
        check=True,
        capture_output=True,
    )
    run_compact(c3_cfg)

    # Plant an unauthenticated/corrupt WAL segment for `bad-writer` at seq=1,
    # AND commit a second valid commit from `good-writer`!
    bad_wal_dir = c3_store / "objects" / "d_public" / "d_wal" / "d_bad-writer"
    bad_wal_dir.mkdir(parents=True, exist_ok=True)
    bad_wal = bad_wal_dir / "f_00000000000000000001.wal.obj"
    bad_wal.write_bytes(b"\xa2\x63seq\x01\x66digest\x58\x20" + b"\xde" * 32)  # invalid/unauthenticated CBOR WAL

    c3_src2 = WORK / "c3-src2"
    c3_src2.mkdir(parents=True, exist_ok=True)
    (c3_src2 / "good.txt").write_text("good-v2-unwedged\n")
    subprocess.run(
        [
            f"{TERRANE_BIN}/terrane", "commit",
            "--store", f"file://{c3_store}", "--token", str(good_bundle),
            "--ref", "heads/main", "--message", "good-v2", str(c3_src2), "--json",
        ],
        check=True,
        capture_output=True,
    )
    # Compactor must fold good-writer without wedging and isolate bad-writer.
    c3_rep = run_compact(c3_cfg)
    assert c3_rep["compacted"] is True, c3_rep
    assert c3_rep.get("quarantinedWriters", 0) >= 1, c3_rep

    # Age corrupt WAL past grace -> GC must quarantine it cleanly (not abort!) and then delete it!
    set_fs_object_time(bad_wal, int(time.time()) - 300)
    gc_out1 = run_gc(c3_cfg)
    q_dir = c3_store / "objects" / "d_gc" / "d_quarantine-wal"
    q_files = list(q_dir.rglob("f_*.obj")) if q_dir.exists() else []
    assert q_files, f"expected quarantined WAL under gc/quarantine-wal/, got none ({gc_out1})"
    for qf in q_files:
        set_fs_object_time(qf, int(time.time()) - 300)
    run_gc(c3_cfg)
    assert not bad_wal.exists(), "corrupt WAL should be deleted after quarantine grace"

    c3_out = WORK / "c3-out"
    subprocess.run(
        [
            f"{TERRANE_BIN}/terrane", "checkout",
            "--store", f"file://{c3_store}", "heads/main", str(c3_out),
        ],
        check=True,
    )
    assert (c3_out / "good.txt").read_text() == "good-v2-unwedged\n"
    print("CHAOS_3 corrupt WAL isolation + quarantine + GC cleanup PASSED", flush=True)

    # =========================================================================
    # PART E (Chaos #4): Conditional-PUT post-commit retry simulation via S3 proxy
    # =========================================================================
    class FaultingS3State:
        def __init__(self):
            self.lock = threading.Lock()
            self.objects = {}  # key -> (bytes, etag, mtime)
            self.ver = 0
            self.fault_prefix = None  # key substring to commit-then-503 once
            self.fault_armed = False
            self.faulted_key = None
            self.put_counts = {}

        def next_etag(self, body):
            self.ver += 1
            return '"' + hashlib.sha256(str(self.ver).encode() + body).hexdigest()[:32] + '"'

    s3_state = FaultingS3State()

    class FaultingS3Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _date_hdr(self):
            return email.utils.formatdate(time.time(), usegmt=True)

        def _parse_bucket_key(self):
            parsed = urllib.parse.urlsplit(self.path)
            parts = parsed.path.lstrip("/").split("/", 1)
            bucket = parts[0]
            key = urllib.parse.unquote(parts[1]) if len(parts) > 1 else ""
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            return bucket, key, qs

        def _send(self, code, body=b"", headers=None, head_only=False):
            hdrs = {"Date": self._date_hdr(), "Content-Length": str(len(body))}
            if headers:
                hdrs.update(headers)
            self.send_response(code)
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            if not head_only and body:
                self.wfile.write(body)

        def _read_body(self):
            cl = self.headers.get("Content-Length")
            if cl is not None:
                return self.rfile.read(int(cl))
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                out = bytearray()
                while True:
                    line = self.rfile.readline().strip()
                    if not line:
                        break
                    sz = int(line.split(b";", 1)[0], 16)
                    if sz == 0:
                        self.rfile.readline()
                        break
                    out.extend(self.rfile.read(sz))
                    self.rfile.readline()
                return bytes(out)
            return b""

        def do_HEAD(self):
            _, key, _ = self._parse_bucket_key()
            with s3_state.lock:
                obj = s3_state.objects.get(key)
            if obj is None:
                self._send(404, b"", head_only=True)
                return
            body, etag, mtime = obj
            lm = email.utils.formatdate(mtime, usegmt=True)
            self._send(
                200,
                b"",
                headers={
                    "ETag": etag,
                    "Last-Modified": lm,
                    "Content-Length": str(len(body)),
                },
                head_only=True,
            )

        def do_GET(self):
            bucket, key, qs = self._parse_bucket_key()
            if not key and qs.get("list-type") == ["2"]:
                prefix = qs.get("prefix", [""])[0]
                with s3_state.lock:
                    items = [
                        (k, len(v[0]), v[1], v[2])
                        for k, v in sorted(s3_state.objects.items())
                        if k.startswith(prefix)
                    ]
                parts = [
                    '<?xml version="1.0" encoding="UTF-8"?>',
                    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
                    f"<Name>{xmlutils.escape(bucket)}</Name>",
                    f"<Prefix>{xmlutils.escape(prefix)}</Prefix>",
                    f"<KeyCount>{len(items)}</KeyCount>",
                    "<MaxKeys>1000</MaxKeys>",
                    "<IsTruncated>false</IsTruncated>",
                ]
                for k, sz, etag, mtime in items:
                    iso = datetime.datetime.fromtimestamp(mtime, datetime.timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%S.000Z"
                    )
                    parts.append(
                        f"<Contents><Key>{xmlutils.escape(k)}</Key>"
                        f"<LastModified>{iso}</LastModified>"
                        f"<ETag>{xmlutils.escape(etag)}</ETag>"
                        f"<Size>{sz}</Size></Contents>"
                    )
                parts.append("</ListBucketResult>")
                xml_body = "".join(parts).encode("utf-8")
                self._send(200, xml_body, headers={"Content-Type": "application/xml"})
                return

            with s3_state.lock:
                obj = s3_state.objects.get(key)
            if obj is None:
                self._send(404, b"<Error><Code>NoSuchKey</Code></Error>", headers={"Content-Type": "application/xml"})
                return
            body, etag, mtime = obj
            lm = email.utils.formatdate(mtime, usegmt=True)
            rng = self.headers.get("Range")
            if rng and rng.startswith("bytes="):
                s_str, e_str = rng[6:].split("-", 1)
                start = int(s_str)
                end = min(int(e_str), len(body) - 1) if e_str else len(body) - 1
                if start > end or start >= len(body):
                    self._send(416, b"")
                    return
                sub = body[start:end + 1]
                self._send(
                    206,
                    sub,
                    headers={
                        "ETag": etag,
                        "Last-Modified": lm,
                        "Content-Range": f"bytes {start}-{end}/{len(body)}",
                    },
                )
                return
            self._send(200, body, headers={"ETag": etag, "Last-Modified": lm})

        def do_PUT(self):
            _, key, _ = self._parse_bucket_key()
            body = self._read_body()
            inm = self.headers.get("If-None-Match")
            im = self.headers.get("If-Match")
            inject_503 = False
            with s3_state.lock:
                s3_state.put_counts[key] = s3_state.put_counts.get(key, 0) + 1
                existing = s3_state.objects.get(key)
                if inm == "*" and existing is not None:
                    self._send(
                        412,
                        b"<Error><Code>PreconditionFailed</Code><Message>exists</Message></Error>",
                        headers={"Content-Type": "application/xml"},
                    )
                    return
                if im is not None:
                    if existing is None or existing[1] != im:
                        self._send(
                            412,
                            b"<Error><Code>PreconditionFailed</Code><Message>mismatch</Message></Error>",
                            headers={"Content-Type": "application/xml"},
                        )
                        return
                etag = s3_state.next_etag(body)
                s3_state.objects[key] = (body, etag, time.time())
                if s3_state.fault_armed and s3_state.fault_prefix and s3_state.fault_prefix in key and inm == "*":
                    s3_state.fault_armed = False
                    s3_state.faulted_key = key
                    inject_503 = True
            if inject_503:
                # Commit succeeded on S3, but response is lost / 503!
                self._send(
                    503,
                    b"<Error><Code>ServiceUnavailable</Code><Message>injected post-commit fault</Message></Error>",
                    headers={"Content-Type": "application/xml"},
                )
                return
            self._send(200, b"", headers={"ETag": etag})

        def do_DELETE(self):
            _, key, _ = self._parse_bucket_key()
            with s3_state.lock:
                s3_state.objects.pop(key, None)
            self._send(204, b"")

    class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True
        daemon_threads = True

    s3_srv = ThreadedTCPServer(("127.0.0.1", 0), FaultingS3Handler)
    s3_port = s3_srv.server_address[1]
    s3_thread = threading.Thread(target=s3_srv.serve_forever, daemon=True)
    s3_thread.start()

    try:
        s3_env = os.environ.copy()
        s3_env["AWS_ACCESS_KEY_ID"] = "test"
        s3_env["AWS_SECRET_ACCESS_KEY"] = "test"
        s3_env["AWS_REGION"] = "us-east-1"
        s3_env["AWS_ENDPOINT_URL"] = f"http://127.0.0.1:{s3_port}"

        s3_init = json.loads(
            subprocess.check_output(
                [f"{TERRANE_BIN}/terrane", "init", "--store", "s3://chaos-bucket", "--json"],
                env=s3_env,
                text=True,
            )
        )
        c4_src = WORK / "c4-src"
        c4_src.mkdir(parents=True, exist_ok=True)
        (c4_src / "s3.txt").write_text("s3-post-commit-retry-safe\n")
        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane", "commit",
                "--store", "s3://chaos-bucket", "--token", str(admin_bundle),
                "--ref", "heads/main", "--message", "s3-c4", str(c4_src), "--json",
            ],
            env=s3_env,
            check=True,
            capture_output=True,
        )

        # Arm a one-shot post-commit 503 on the conditional create of `public/leases/compact`!
        s3_state.fault_prefix = "public/leases/compact"
        s3_state.fault_armed = True
        c4_fail = subprocess.run(
            [
                f"{TERRANE_BIN}/terrane-compact",
                "--s3-bucket", "chaos-bucket",
                "--s3-endpoint", f"http://127.0.0.1:{s3_port}",
                "--s3-path-style",
                "--domain", "public",
                "--holder", "s3-fault-holder",
                "--snapshot-key-file", str(snap_key),
                "--ts-key-file", str(ts_key),
                "--issuer-key", ISSUER_PUB,
                "--lease-term", "2",
                "--lease-margin", "1",
                "--once", "--json",
            ],
            env=s3_env,
            capture_output=True,
            text=True,
        )
        assert s3_state.faulted_key is not None, "post-commit 503 fault never triggered!"
        assert s3_state.put_counts[s3_state.faulted_key] == 1, (
            f"S3Store retried conditional PUT into false 412! count={s3_state.put_counts[s3_state.faulted_key]}"
        )
        assert c4_fail.returncode != 0, "expected terrane-compact to surface transient 503 cleanly"

        # Wait 2.5s for the committed 2s lease to expire, then re-run terrane-compact:
        # must cleanly take over via conditional SWAP and publish a valid L1 manifest!
        time.sleep(2.5)
        c4_ok = json.loads(
            subprocess.check_output(
                [
                    f"{TERRANE_BIN}/terrane-compact",
                    "--s3-bucket", "chaos-bucket",
                    "--s3-endpoint", f"http://127.0.0.1:{s3_port}",
                    "--s3-path-style",
                    "--domain", "public",
                    "--holder", "s3-fault-holder",
                    "--snapshot-key-file", str(snap_key),
                    "--ts-key-file", str(ts_key),
                    "--issuer-key", ISSUER_PUB,
                    "--lease-term", "10",
                    "--lease-margin", "2",
                    "--once", "--json",
                ],
                env=s3_env,
                text=True,
            )
        )
        assert c4_ok["compacted"] is True, c4_ok
        c4_out = WORK / "c4-out"
        subprocess.run(
            [f"{TERRANE_BIN}/terrane", "checkout", "--store", "s3://chaos-bucket", "heads/main", str(c4_out)],
            env=s3_env,
            check=True,
        )
        assert (c4_out / "s3.txt").read_text() == "s3-post-commit-retry-safe\n"
        print("CHAOS_4 S3 conditional-PUT post-commit 503 disambiguation PASSED", flush=True)
    finally:
        s3_srv.shutdown()

    # =========================================================================
    # PART F (Chaos #5): Concurrent terrane-gc while terrane-compact runs
    # =========================================================================
    c5_store = WORK / "chaos5-store"
    c5_init = json.loads(
        subprocess.check_output(
            [f"{TERRANE_BIN}/terrane", "init", "--store", f"file://{c5_store}", "--json"],
            text=True,
        )
    )
    c5_cfg = WORK / "chaos5.toml"
    write_cfg(c5_cfg, f"file://{c5_store}", c5_init["catalogId"], 18505, grace=2)
    c5_cfg.write_text(
        c5_cfg.read_text()
        .replace("compactLeaseTerm = 2", "compactLeaseTerm = 30")
        .replace("compactLeaseMargin = 1", "compactLeaseMargin = 5")
        .replace("leaseTerm = 2", "leaseTerm = 30")
        .replace("leaseMargin = 1", "leaseMargin = 5")
    )

    gc_log = WORK / "c5-gc.log"
    gc_proc = subprocess.Popen(
        [f"{TERRANE_BIN}/terrane-gc", "--config", str(c5_cfg), "--interval-secs", "1"],
        stdout=open(gc_log, "wb"),
        stderr=subprocess.STDOUT,
    )
    c5_compact_log = WORK / "c5-compact.log"
    c5_compact_proc = subprocess.Popen(
        [f"{TERRANE_BIN}/terrane-compact", "--config", str(c5_cfg), "--domain", "public"],
        stdout=open(c5_compact_log, "wb"),
        stderr=subprocess.STDOUT,
    )
    c5_m_dir = c5_store / "objects" / "d_public" / "d_manifests"
    c5_refs = []
    try:
        for i in range(8):
            src = WORK / f"c5-src-{i}"
            src.mkdir(parents=True, exist_ok=True)
            payload = os.urandom(128 * 1024)
            (src / f"file-{i}.bin").write_bytes(payload)
            ref = f"heads/c5-branch-{i}"
            subprocess.run(
                [
                    f"{TERRANE_BIN}/terrane", "commit",
                    "--store", f"file://{c5_store}", "--token", str(admin_bundle),
                    "--ref", ref, "--message", f"c5-{i}", str(src), "--json",
                ],
                check=True,
                capture_output=True,
            )
            c5_refs.append((ref, f"file-{i}.bin", hashlib.sha256(payload).hexdigest()))
            time.sleep(0.5)
            assert gc_proc.poll() is None, f"concurrent terrane-gc crashed:\n{gc_log.read_text()}"
            assert c5_compact_proc.poll() is None, f"concurrent terrane-compact crashed:\n{c5_compact_log.read_text()}"
        # Wait for compactor to fold all 8 branches while GC continues sweeping concurrently!
        deadline = time.monotonic() + 20.0
        while not list(c5_m_dir.glob("f_*.manifest.obj")):
            assert time.monotonic() < deadline, f"no manifest published:\n{c5_compact_log.read_text()}"
            time.sleep(0.5)
        time.sleep(3.0)
        assert gc_proc.poll() is None, f"concurrent terrane-gc crashed:\n{gc_log.read_text()}"
        assert c5_compact_proc.poll() is None, f"concurrent terrane-compact crashed:\n{c5_compact_log.read_text()}"
    finally:
        stop_proc(c5_compact_proc)
        stop_proc(gc_proc)

    # Verify ZERO data loss across all 8 committed branches after concurrent GC + compaction!
    for ref, fname, want_sha in c5_refs:
        out_dir = WORK / "c5-verify"
        if out_dir.exists():
            shutil.rmtree(out_dir)
        subprocess.run(
            [f"{TERRANE_BIN}/terrane", "checkout", "--store", f"file://{c5_store}", ref, str(out_dir)],
            check=True,
        )
        got_sha = hashlib.sha256((out_dir / fname).read_bytes()).hexdigest()
        assert got_sha == want_sha, (ref, got_sha, want_sha)
    print("CHAOS_5 concurrent terrane-gc + terrane-compact zero data loss PASSED", flush=True)
    print("TERRANE_RETENTION_GC_CHAOS_PASS", flush=True)
    PY
  '';
}
