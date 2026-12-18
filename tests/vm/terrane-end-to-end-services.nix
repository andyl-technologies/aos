##! Headless Firecracker KVM end-to-end service & protocol qualification test.
##!
##! Exercises real multi-process Terrane production workflows over loopback TLS:
##!   1. Live `terraned` with real TLS certificate (`rustls`, ALPN `h2`/`http/1.1`),
##!      `[catalog]` Snapshot/Timestamp verification keys & QA quorum rule, and
##!      opt-in Nix/REAPI/OCI/Actions protocol surfaces backed by `FsStore`
##!   2. Strict HTTP/2 trailing `HEADERS` verification on `GetCapabilities`
##!      (`grpc-status: 0` strictly in trailers after `DATA`, never in initial
##!      response headers)
##!   3. Full round-trip write + read + restart persistence across all 4 surfaces:
##!      - Nix: `.narinfo` (`Compression: zstd`, `URL: nar/<hash>.nar.zst`) +
##!        streaming `.nar.zst` download & SHA-256 verification
##!      - REAPI v2: `ActionResult` preserving `output_symlinks` +
##!        `execution_metadata`, and `> 4 MiB` `ByteStream/Write` + chunked
##!        `ByteStream/Read` (`<= 2 MiB` frames)
##!      - OCI v1.1: `Content-Range` chunked upload (`416` on mismatch) + HTTP
##!        `Range` (`206 Partial Content`) download
##!      - Actions v2: Twirp upload (absolute SAS URLs without `Terrane-Proof`)
##!        + HTTP `Range` (`206`) download
##!   4. Full `terrane` CLI workflow over `https://` (`SSL_CERT_FILE`), `> 64 MiB`
##!      cumulative packs + `> 128 MiB` single object across `terraned` restart
##!      with zero 404s and 100% read integrity
##!   5. Live `terrane-compact --once` L0 WAL -> L1 Prolly multimap compaction +
##!      authenticated `GET /v1/public/catalog/_manifest` (`200`) + `endorse` ->
##!      `--selector` resolution -> `promote` -> `recall` deny-overrides &
##!      blocked recall laundering
##!   6. Live `terrane-job` multi-shard map + mid-shard forced failure + durable
##!      `ns = "jobs"` WAL `CursorRecord` checkpoint auto-resume + `--fold --into`
##!   7. Real `quotaBytes` + `retention` (`idle_ttl`) compaction eviction +
##!      live-pack reclamation in `terrane-gc` proving store pack count and byte
##!      size actually shrink, plus orphan-file reclamation
##!   8. Real execution of `pkgs.terrane-edge-dist` (`index.wasm` + `shim.mjs`)
##!      inside AOS-built `pkgs.nodejs` serving live requests against the store
{
  testing,
  pkgs,
}:
testing.mkVMTest {
  name = "terrane-end-to-end-services";
  memory = 1536;
  extraWritableMiB = 1536;
  timeout = 420;
  rootfsDeps = [
    pkgs.terrane
    pkgs.terrane-edge-dist
    pkgs.nodejs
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
    import hashlib
    import json
    import os
    import pathlib
    import signal
    import socket
    import ssl
    import stat
    import struct
    import subprocess
    import tempfile
    import time

    TERRANE_BIN = "${pkgs.terrane}/bin"
    EDGE_DIST = pathlib.Path("${pkgs.terrane-edge-dist}")
    NODE_BIN = "${pkgs.nodejs}/bin/node"
    ZSTD_BIN = "${pkgs.zstd}/bin/zstd"
    OPENSSL_BIN = "${pkgs.openssl}/bin/openssl"
    CURL_BIN = "${pkgs.curl}/bin/curl"

    # Use ext4 rootfs (`/var/work`) rather than tmpfs (`/tmp`) so > 64 MiB packs
    # and > 128 MiB objects live on real disk and never consume guest RAM.
    WORK = pathlib.Path("/var/work/terrane-e2e")
    STORE_DIR = WORK / "store"
    TLS_DIR = WORK / "tls"
    KEYS_DIR = WORK / "keys"
    for d in (WORK, STORE_DIR, TLS_DIR, KEYS_DIR):
        d.mkdir(parents=True, exist_ok=True)

    # ---- Minimal RFC 7541 HPACK + HTTP/2 client over TLS ALPN h2 ----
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
            bit = (code >> shift) & 1
            node = node.setdefault(bit, {})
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
        s = huff_decode(raw) if huff else raw
        return s.decode("utf-8", errors="replace"), idx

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
        hdr = bytes([(ln >> 16) & 0xff, (ln >> 8) & 0xff, ln & 0xff, ftype, flags]) + struct.pack(">I", stream_id & 0x7fffffff)
        return hdr + payload

    def recv_exact(sock, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise EOFError("unexpected EOF on h2 socket")
            buf.extend(chunk)
        return bytes(buf)

    def grpc_tls_call(port, ca_cert, path, proto_frames, extra_headers=None):
        """Send one gRPC call over TLS ALPN h2 and strictly separate initial HEADERS, DATA, and trailing HEADERS."""
        ctx = ssl.create_default_context(cafile=str(ca_cert))
        ctx.set_alpn_protocols(["h2"])
        raw_sock = socket.create_connection(("127.0.0.1", port), timeout=60.0)
        sock = ctx.wrap_socket(raw_sock, server_hostname="localhost")
        sock.settimeout(60.0)
        try:
            assert sock.selected_alpn_protocol() == "h2", sock.selected_alpn_protocol()
            sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            # Increase initial flow-control window to 16 MiB for multi-MiB ByteStream reads.
            sock.sendall(h2_frame(0x04, 0x00, 0, struct.pack(">HI", 0x04, 16 * 1024 * 1024)))
            sock.sendall(h2_frame(0x08, 0x00, 0, struct.pack(">I", 16 * 1024 * 1024)))

            pb = path.encode("utf-8")
            hdr_block = (
                b"\x83\x87"  # :method POST, :scheme https
                + hpack_lit(":authority", f"127.0.0.1:{port}")
                + b"\x04" + hpack_encode_int(len(pb), 7, 0) + pb
                + hpack_lit("content-type", "application/grpc")
                + hpack_lit("te", "trailers")
            )
            for k, v in (extra_headers or []):
                hdr_block += hpack_lit(k.lower(), v)
            sock.sendall(h2_frame(0x01, 0x04, 1, hdr_block))

            body = bytearray()
            for msg in proto_frames:
                body.extend(b"\x00" + struct.pack(">I", len(msg)) + msg)

            # Respect default 16 KiB H2 DATA frame limit and drain incoming WINDOW_UPDATEs.
            send_off = 0
            conn_win = 65535
            stream_win = 65535
            dyn = []
            initial_headers = None
            trailing_headers = None
            seen_data = False
            data = bytearray()
            server_done = False

            def process_one_frame():
                nonlocal conn_win, stream_win, initial_headers, trailing_headers, seen_data, server_done
                fh = recv_exact(sock, 9)
                ln = (fh[0] << 16) | (fh[1] << 8) | fh[2]
                ftype = fh[3]
                flags = fh[4]
                sid = struct.unpack(">I", fh[5:9])[0] & 0x7fffffff
                payload = recv_exact(sock, ln) if ln else b""
                if ftype == 0x04 and not (flags & 0x01):
                    # Parse server SETTINGS_INITIAL_WINDOW_SIZE if present.
                    for off in range(0, len(payload), 6):
                        if off + 6 <= len(payload):
                            s_id, s_val = struct.unpack(">HI", payload[off:off + 6])
                            if s_id == 0x04:
                                stream_win = s_val
                    sock.sendall(h2_frame(0x04, 0x01, 0, b""))
                elif ftype == 0x06 and not (flags & 0x01):
                    sock.sendall(h2_frame(0x06, 0x01, 0, payload))
                elif ftype == 0x08:
                    inc = struct.unpack(">I", payload[:4])[0] & 0x7fffffff
                    if sid == 0:
                        conn_win += inc
                    elif sid == 1:
                        stream_win += inc
                elif ftype == 0x01 and sid == 1:
                    block = payload
                    pad = 0
                    off = 0
                    if flags & 0x08:
                        pad = block[0]
                        off += 1
                    if flags & 0x20:
                        off += 5
                    block = block[off:len(block) - pad if pad else len(block)]
                    decoded = {k.lower(): v for k, v in hpack_decode_block(block, dyn)}
                    if initial_headers is None:
                        initial_headers = decoded
                    else:
                        trailing_headers = decoded
                    if flags & 0x01:
                        server_done = True
                elif ftype == 0x00 and sid == 1:
                    chunk = payload
                    if flags & 0x08:
                        pad = chunk[0]
                        chunk = chunk[1:len(chunk) - pad]
                    if chunk:
                        seen_data = True
                        data.extend(chunk)
                    if len(payload) > 0:
                        sock.sendall(h2_frame(0x08, 0x00, 0, struct.pack(">I", len(payload))))
                        sock.sendall(h2_frame(0x08, 0x00, 1, struct.pack(">I", len(payload))))
                    if flags & 0x01:
                        server_done = True
                elif ftype == 0x03 and sid == 1:
                    raise RuntimeError(f"RST_STREAM on stream 1: {payload.hex()}")
                elif ftype == 0x07:
                    raise RuntimeError(f"GOAWAY: {payload.hex()}")

            # Consume initial server SETTINGS before streaming large request bodies.
            process_one_frame()
            while send_off < len(body) or len(body) == 0:
                if len(body) == 0:
                    sock.sendall(h2_frame(0x00, 0x01, 1, b""))
                    break
                avail = min(conn_win, stream_win, 16384, len(body) - send_off)
                if avail <= 0:
                    process_one_frame()
                    if server_done:
                        break
                    continue
                chunk = bytes(body[send_off:send_off + avail])
                send_off += avail
                conn_win -= avail
                stream_win -= avail
                end_flag = 0x01 if send_off >= len(body) else 0x00
                sock.sendall(h2_frame(0x00, end_flag, 1, chunk))

            while not server_done:
                process_one_frame()

            frames = []
            off = 0
            while off + 5 <= len(data):
                flen = struct.unpack(">I", data[off + 1:off + 5])[0]
                frames.append(bytes(data[off + 5:off + 5 + flen]))
                off += 5 + flen

            assert initial_headers is not None, "missing initial HTTP/2 HEADERS"
            if seen_data:
                assert "grpc-status" not in initial_headers, (
                    f"grpc-status illegally placed in initial HEADERS on non-empty gRPC response: {initial_headers}"
                )
                assert trailing_headers is not None and "grpc-status" in trailing_headers, (
                    f"grpc-status missing from HTTP/2 trailing HEADERS after DATA: init={initial_headers} trail={trailing_headers}"
                )
                status = int(trailing_headers["grpc-status"])
                msg = trailing_headers.get("grpc-message", "")
            else:
                merged_hdrs = dict(initial_headers)
                if trailing_headers:
                    merged_hdrs.update(trailing_headers)
                status = int(merged_hdrs.get("grpc-status", "0"))
                msg = merged_hdrs.get("grpc-message", "")
            return status, msg, frames, initial_headers, trailing_headers
        finally:
            sock.close()

    # ---- Minimal protobuf helpers ----
    def pb_varint(n):
        out = bytearray()
        if n < 0:
            n &= (1 << 64) - 1
        while n >= 0x80:
            out.append((n & 0x7f) | 0x80)
            n >>= 7
        out.append(n)
        return bytes(out)

    def pb_field_varint(tag, val):
        return pb_varint((tag << 3) | 0) + pb_varint(val)

    def pb_field_bytes(tag, data):
        return pb_varint((tag << 3) | 2) + pb_varint(len(data)) + data

    def pb_field_str(tag, s):
        return pb_field_bytes(tag, s.encode("utf-8"))

    def pb_parse(buf):
        fields = []
        idx = 0
        while idx < len(buf):
            tag_val = 0
            shift = 0
            while True:
                b = buf[idx]
                idx += 1
                tag_val |= (b & 0x7f) << shift
                if not (b & 0x80):
                    break
                shift += 7
            fnum = tag_val >> 3
            wtype = tag_val & 0x7
            if wtype == 0:
                v = 0
                shift = 0
                while True:
                    b = buf[idx]
                    idx += 1
                    v |= (b & 0x7f) << shift
                    if not (b & 0x80):
                        break
                    shift += 7
                fields.append((fnum, wtype, v))
            elif wtype == 2:
                ln = 0
                shift = 0
                while True:
                    b = buf[idx]
                    idx += 1
                    ln |= (b & 0x7f) << shift
                    if not (b & 0x80):
                        break
                    shift += 7
                fields.append((fnum, wtype, buf[idx:idx + ln]))
                idx += ln
            elif wtype == 5:
                fields.append((fnum, wtype, buf[idx:idx + 4]))
                idx += 4
            elif wtype == 1:
                fields.append((fnum, wtype, buf[idx:idx + 8]))
                idx += 8
            else:
                raise ValueError(f"unsupported wire type {wtype}")
        return fields

    # ---- Nix NAR & Nix base32 helpers ----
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

    def ed25519_pub_hex(seed_bytes):
        pkcs8_der = bytes.fromhex("302e020100300506032b657004220420") + seed_bytes
        with tempfile.NamedTemporaryFile() as f:
            f.write(pkcs8_der)
            f.flush()
            pub_der = subprocess.check_output(
                [OPENSSL_BIN, "pkey", "-inform", "DER", "-in", f.name, "-pubout", "-outform", "DER"]
            )
        return pub_der[-32:].hex()

    # 1. Generate a real two-tier EC PKI (root CA + leaf server cert with SAN)
    # so rustls/webpki accepts the server cert (webpki rejects CA:TRUE as leaf).
    ca_cert_path = TLS_DIR / "ca.pem"
    ca_key_path = TLS_DIR / "ca.key"
    ca_cfg = TLS_DIR / "ca.cnf"
    ca_cfg.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "x509_extensions=v3_ca\n"
        "prompt=no\n"
        "[dn]\n"
        "CN=Terrane VM Test CA\n"
        "[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n"
    )
    subprocess.run(
        [
            OPENSSL_BIN, "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", str(ca_key_path), "-out", str(ca_cert_path),
            "-days", "2", "-nodes", "-config", str(ca_cfg),
        ],
        check=True,
        capture_output=True,
    )

    cert_path = TLS_DIR / "server.pem"
    key_path = TLS_DIR / "server.key"
    csr_path = TLS_DIR / "server.csr"
    leaf_cfg = TLS_DIR / "leaf.cnf"
    leaf_cfg.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "prompt=no\n"
        "[dn]\n"
        "CN=localhost\n"
        "[v3_leaf]\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
    )
    subprocess.run(
        [
            OPENSSL_BIN, "req", "-new", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", str(key_path), "-out", str(csr_path),
            "-nodes", "-config", str(leaf_cfg),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            OPENSSL_BIN, "x509", "-req", "-in", str(csr_path),
            "-CA", str(ca_cert_path), "-CAkey", str(ca_key_path), "-CAcreateserial",
            "-out", str(cert_path), "-days", "2",
            "-extfile", str(leaf_cfg), "-extensions", "v3_leaf",
        ],
        check=True,
        capture_output=True,
    )

    PACK_CACHE = WORK / "pack-cache"

    def run_terrane(*args, extra_env=None, check=True):
        env = os.environ.copy()
        env["SSL_CERT_FILE"] = str(ca_cert_path)
        env["TERRANE_PACK_CACHE"] = str(PACK_CACHE)
        if extra_env:
            env.update(extra_env)
        res = subprocess.run(
            [f"{TERRANE_BIN}/terrane", *args],
            capture_output=True,
            text=True,
            env=env,
        )
        if check and res.returncode != 0:
            raise RuntimeError(
                f"terrane {args} failed ({res.returncode}): stdout={res.stdout!r} stderr={res.stderr!r}"
            )
        return res

    # Initialize FsStore and mint distinct Ed25519 issuer, Snapshot, Timestamp, and QA endorser keys.
    store_url = f"file://{STORE_DIR}"
    init_res = json.loads(run_terrane("init", "--store", store_url, "--json").stdout)
    assert init_res["initialized"] is True, init_res
    catalog_id = init_res["catalogId"]
    assert len(catalog_id) == 32, init_res

    issuer_seed = KEYS_DIR / "issuer.key"
    snapshot_seed = KEYS_DIR / "snapshot.key"
    ts_seed = KEYS_DIR / "timestamp.key"
    endorser_seed = KEYS_DIR / "qa-endorser.key"
    for p, start in (
        (issuer_seed, 1),
        (snapshot_seed, 33),
        (ts_seed, 65),
        (endorser_seed, 97),
    ):
        p.write_bytes(bytes(range(start, start + 32)))
        os.chmod(p, 0o600)

    snapshot_pub_hex = ed25519_pub_hex(snapshot_seed.read_bytes())
    ts_pub_hex = ed25519_pub_hex(ts_seed.read_bytes())
    endorser_pub_hex = ed25519_pub_hex(endorser_seed.read_bytes())

    now_ts = int(time.time())
    admin_bundle = WORK / "admin.tok"
    issued = json.loads(
        run_terrane(
            "token", "issue",
            "--domain", "public",
            "--subject", "vm-admin",
            "--grant", "**=read,fork,commit,tag,admin",
            "--grant", "wal/vm-admin=commit",
            "--claim", "writer_id=vm-admin",
            "--claim", "env=vm",
            "--expires", str(now_ts + 7200),
            "--key", str(issuer_seed),
            "--output", str(admin_bundle),
            "--json",
        ).stdout
    )
    assert stat.S_IMODE(os.stat(admin_bundle).st_mode) == 0o600
    assert issued["id"].startswith("blake3:"), issued
    issuer_pub_hex = issued["issuer"]
    assert len(issuer_pub_hex) == 64, issued

    shown = json.loads(run_terrane("token", "show", str(admin_bundle), "--json").stdout)
    assert shown["subject"] == "vm-admin", shown
    assert shown["grants"], shown
    assert len(shown["claims"]) == 2, shown

    ro_bundle = WORK / "readonly.tok"
    run_terrane(
        "token", "attenuate", str(admin_bundle),
        "--domain", "public",
        "--grant", "**=read",
        "--before", str(now_ts + 3600),
        "--provenance", "origin.env=vm",
        "--output", str(ro_bundle),
        "--json",
    )
    assert stat.S_IMODE(os.stat(ro_bundle).st_mode) == 0o600
    ro_shown = json.loads(run_terrane("token", "show", str(ro_bundle), "--json").stdout)
    assert any(c.get("kind") == "provenance" for c in ro_shown["caveats"]), ro_shown

    # Bootstrap genesis L1 manifest + signed Snapshot + Timestamp + Hotcache via terrane-compact --once
    # with a short 2s lease so step 5 also exercises live lease takeover (epoch 1 -> epoch 2).
    genesis_compact_at = time.monotonic()
    genesis_compact = json.loads(
        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane-compact",
                "--store", store_url,
                "--domain", "public",
                "--issuer-key", issuer_pub_hex,
                "--snapshot-key-file", str(snapshot_seed),
                "--ts-key-file", str(ts_seed),
                "--lease-term", "2",
                "--lease-margin", "1",
                "--once",
                "--json",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    assert genesis_compact["compacted"] is True, genesis_compact

    # Opt-in stock-client bearer token file for Nix/REAPI/OCI/Actions surface round-trips.
    SURFACE_BEARER = "vm-e2e-stock-surface-bearer"
    bearer_file = WORK / "surface-bearers.json"
    bearer_file.write_text(json.dumps([
        {
            "token": SURFACE_BEARER,
            "subject": "vm-surface-writer",
            "domain": "public",
            "surfaces": ["nix", "reapi", "oci", "actions"],
            "read": True,
            "commit": True,
        }
    ]))
    os.chmod(bearer_file, 0o600)

    # 2. Boot live TLS terraned with [catalog] verification keys, QA quorum rule, and opt-in exposures.
    gw_cfg = WORK / "terraned.toml"
    gw_cfg.write_text(
        f'issuers = ["{issuer_pub_hex}"]\n'
        f'ipcDir = "{WORK}/ipc"\n'
        "\n"
        "[[tiers]]\n"
        'kind = "directory"\n'
        f'location = "{store_url}"\n'
        "home = true\n"
        "\n"
        "[[exposures]]\n"
        'view = "heads/surface/nix"\n'
        'domain = "public"\n'
        'surface = "nix"\n'
        'endpoint = "https://127.0.0.1:18443/nix"\n'
        'reader = "following"\n'
        'writer = "manual"\n'
        f'tokenFile = "{admin_bundle}"\n'
        "\n"
        "[[exposures]]\n"
        'view = "heads/surface/reapi"\n'
        'domain = "public"\n'
        'surface = "reapi"\n'
        'endpoint = "https://127.0.0.1:18443/reapi"\n'
        'reader = "following"\n'
        'writer = "manual"\n'
        f'tokenFile = "{admin_bundle}"\n'
        "\n"
        "[[exposures]]\n"
        'view = "heads/surface/oci"\n'
        'domain = "public"\n'
        'surface = "oci"\n'
        'endpoint = "https://127.0.0.1:18443/oci"\n'
        'reader = "following"\n'
        'writer = "manual"\n'
        f'tokenFile = "{admin_bundle}"\n'
        "\n"
        "[[exposures]]\n"
        'view = "heads/surface/actions"\n'
        'domain = "public"\n'
        'surface = "actions"\n'
        'endpoint = "https://127.0.0.1:18443/actions"\n'
        'reader = "following"\n'
        'writer = "manual"\n'
        f'tokenFile = "{admin_bundle}"\n'
        "\n"
        "[gateway]\n"
        'address = "127.0.0.1:18443"\n'
        'publicUrl = "https://127.0.0.1:18443"\n'
        f'tlsCert = "{cert_path}"\n'
        f'tlsKey = "{key_path}"\n'
        f'surfaceBearerTokens = "{bearer_file}"\n'
        "maxPack = 134217728\n"
        "\n"
        "[catalog]\n"
        f'catalogId = "{catalog_id}"\n'
        f'snapshotKeys = ["{snapshot_pub_hex}"]\n'
        f'tsKeys = ["{ts_pub_hex}"]\n'
        "compactLeaseTerm = 300\n"
        "compactLeaseMargin = 30\n"
        "\n"
        "[[catalog.quorumRules]]\n"
        'labelKey = "qa"\n'
        'labelValue = "passed"\n'
        f'authorizedEndorsers = ["{endorser_pub_hex}"]\n'
        "threshold = 1\n"
    )

    def start_terraned(cfg_path, port):
        env = os.environ.copy()
        env["TERRANE_REFRESH_INTERVAL_SECS"] = "1"
        proc = subprocess.Popen(
            [f"{TERRANE_BIN}/terraned", "--config", str(cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate()
                raise RuntimeError(f"terraned exited early ({proc.returncode}): {out!r} {err!r}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    return proc
            except OSError:
                time.sleep(0.05)
        proc.kill()
        out, err = proc.communicate()
        raise TimeoutError(f"timed out waiting for terraned on 127.0.0.1:{port}: {out!r} {err!r}")

    def stop_terraned(proc):
        if proc is None:
            return
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=15)
        assert proc.returncode == 0, f"terraned exit={proc.returncode} out={out!r} err={err!r}"

    def curl_req(method, url, headers=None, data_file=None, data_bytes=None, out_file=None, hdr_file=None):
        cmd = [CURL_BIN, "-sS", "--http2", "--cacert", str(ca_cert_path), "-X", method]
        for k, v in (headers or []):
            cmd += ["-H", f"{k}: {v}"]
        if data_file is not None:
            cmd += ["--data-binary", f"@{data_file}"]
        elif data_bytes is not None:
            cmd += ["--data-binary", "@-"]
        if hdr_file is not None:
            cmd += ["-D", str(hdr_file)]
        if out_file is not None:
            cmd += ["-o", str(out_file)]
        else:
            cmd += ["-o", "-"]
        cmd += ["-w", "\n%{http_code} %{http_version}", url]
        res = subprocess.run(
            cmd,
            input=data_bytes,
            check=True,
            capture_output=True,
        )
        stdout = res.stdout
        if out_file is not None:
            meta = stdout.decode("utf-8").strip()
            body = pathlib.Path(out_file).read_bytes()
        else:
            split_idx = stdout.rfind(b"\n")
            body = stdout[:split_idx]
            meta = stdout[split_idx + 1:].decode("utf-8").strip()
        code, ver = meta.split()
        return int(code), ver, body

    terraned_proc = start_terraned(gw_cfg, 18443)
    gw_url = "https://127.0.0.1:18443"
    try:
        # Verify TLS + HTTP/2 ALPN negotiation: GET /v1/store -> 200, unauthenticated
        # catalog lookup -> 404 existence hiding (Terrane.Wire.Gateway).
        store_code, http_ver, _ = curl_req("GET", f"{gw_url}/v1/store")
        assert store_code == 200 and http_ver == "2", (store_code, http_ver)

        unauth_cat, _, _ = curl_req("GET", f"{gw_url}/v1/public/catalog/refs/heads/main")
        assert unauth_cat == 404, f"expected 404 on unauthenticated catalog route, got {unauth_cat}"

        for surface_path in ("/nix-cache-info", "/v2/"):
            code, _, _ = curl_req("GET", f"{gw_url}{surface_path}")
            assert code == 200, (surface_path, code)

        # Strict HTTP/2 trailing HEADERS verification for GetCapabilities:
        # grpc-status: 0 MUST NOT appear in initial HEADERS and MUST arrive in
        # trailing HEADERS strictly after DATA!
        st, msg, caps_frames, caps_init, caps_trail = grpc_tls_call(
            18443,
            ca_cert_path,
            "/build.bazel.remote.execution.v2.Capabilities/GetCapabilities",
            [b""],
        )
        assert st == 0 and len(caps_frames) == 1 and len(caps_frames[0]) > 0, (st, msg, caps_frames)
        assert "grpc-status" not in caps_init, f"grpc-status leaked into initial HEADERS: {caps_init}"
        assert caps_trail is not None and caps_trail.get("grpc-status") == "0", (
            f"expected grpc-status: 0 in trailing HEADERS, got {caps_trail}"
        )

        # Unauthenticated writes MUST fail closed across all 4 surfaces.
        unauth_st, _, _, _, _ = grpc_tls_call(
            18443,
            ca_cert_path,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
            [b""],
        )
        assert unauth_st == 16, f"expected gRPC UNAUTHENTICATED (16), got {unauth_st}"

        for method, surface_path in (
            ("PUT", "/00000000000000000000000000000000.narinfo"),
            ("POST", "/v2/library/app/blobs/uploads/"),
            ("POST", "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry"),
        ):
            code, _, _ = curl_req(
                method,
                f"{gw_url}{surface_path}",
                headers=[("Content-Type", "application/json")],
                data_bytes=b"{}",
            )
            assert code == 401, (method, surface_path, code)

        # ---- 3. Full round-trip write + read across all 4 mounted surfaces ----
        auth_hdr = [("Authorization", f"Bearer {SURFACE_BEARER}")]

        # (3a) Nix surface: .nar.zst + .narinfo (Compression: zstd, URL: nar/<hash>.nar.zst)
        raw_nar = make_file_nar(b"terrane-e2e-nix-zstd-payload-" * 512)
        raw_nar_sha256 = hashlib.sha256(raw_nar).digest()
        raw_nar_b32 = nix_base32(raw_nar_sha256)
        raw_nar_path = WORK / "demo.nar"
        zst_nar_path = WORK / "demo.nar.zst"
        raw_nar_path.write_bytes(raw_nar)
        subprocess.run([ZSTD_BIN, "-q", "-f", "-o", str(zst_nar_path), str(raw_nar_path)], check=True)
        zst_bytes = zst_nar_path.read_bytes()
        zst_b32 = nix_base32(hashlib.sha256(zst_bytes).digest())
        nix_store_hash = "11111111111111111111111111111111"
        narinfo_text = (
            f"StorePath: /nix/store/{nix_store_hash}-e2e-zstd-demo\n"
            f"URL: nar/{zst_b32}.nar.zst\n"
            "Compression: zstd\n"
            f"FileHash: sha256:{zst_b32}\n"
            f"FileSize: {len(zst_bytes)}\n"
            f"NarHash: sha256:{raw_nar_b32}\n"
            f"NarSize: {len(raw_nar)}\n"
            "References:\n"
        )
        code, _, _ = curl_req("PUT", f"{gw_url}/nar/{zst_b32}.nar.zst", headers=auth_hdr, data_file=zst_nar_path)
        assert code == 200, f"PUT .nar.zst failed: {code}"
        code, _, _ = curl_req("PUT", f"{gw_url}/{nix_store_hash}.narinfo", headers=auth_hdr, data_bytes=narinfo_text.encode("utf-8"))
        assert code == 200, f"PUT .narinfo failed: {code}"

        def verify_nix_surface():
            code, _, ni_bytes = curl_req("GET", f"{gw_url}/{nix_store_hash}.narinfo")
            assert code == 200, f"GET .narinfo failed: {code}"
            ni_lines = dict(
                line.split(": ", 1) for line in ni_bytes.decode("utf-8").splitlines() if ": " in line
            )
            assert ni_lines.get("Compression") == "zstd", ni_lines
            nar_url = ni_lines.get("URL", "")
            assert nar_url.startswith("nar/") and nar_url.endswith(".nar.zst"), ni_lines
            dl_zst = WORK / "downloaded.nar.zst"
            code, _, _ = curl_req("GET", f"{gw_url}/{nar_url}", out_file=dl_zst)
            assert code == 200, f"GET {nar_url} failed: {code}"
            decomp = subprocess.check_output([ZSTD_BIN, "-d", "-c", str(dl_zst)])
            assert hashlib.sha256(decomp).digest() == raw_nar_sha256, "decompressed NAR SHA-256 mismatch"

        verify_nix_surface()

        # (3b) REAPI v2 surface: > 4 MiB ByteStream/Write + chunked ByteStream/Read (<= 2 MiB frames)
        #      and ActionResult preserving output_symlinks + execution_metadata.
        reapi_big_blob = os.urandom(5 * 1024 * 1024 + 137)
        reapi_big_sha = hashlib.sha256(reapi_big_blob).hexdigest()
        reapi_big_sz = len(reapi_big_blob)
        bs_write_resource = f"public/uploads/e2e-upload-uuid-1/blobs/{reapi_big_sha}/{reapi_big_sz}"
        write_frames = []
        chunk_sz = 1024 * 1024
        for off in range(0, reapi_big_sz, chunk_sz):
            part = reapi_big_blob[off:off + chunk_sz]
            finish = (off + len(part)) >= reapi_big_sz
            req = pb_field_str(1, bs_write_resource)
            if off > 0:
                req += pb_field_varint(2, off)
            if finish:
                req += pb_field_varint(3, 1)
            req += pb_field_bytes(10, part)
            write_frames.append(req)
        st, msg, w_frames, _, _ = grpc_tls_call(
            18443,
            ca_cert_path,
            "/google.bytestream.ByteStream/Write",
            write_frames,
            extra_headers=auth_hdr,
        )
        assert st == 0 and len(w_frames) == 1, f"ByteStream/Write failed: {st} {msg}"
        w_fields = dict((k, v) for k, _, v in pb_parse(w_frames[0]))
        assert w_fields.get(1) == reapi_big_sz, w_fields

        ac_key_dig = pb_field_str(1, hashlib.sha256(b"e2e-reapi-symlink-action").hexdigest()) + pb_field_varint(2, 24)
        out_sym = pb_field_str(1, "bin/latest") + pb_field_str(2, "../libexec/tool")
        exec_meta = pb_field_str(1, "e2e-vm-worker")
        ar_proto = pb_field_bytes(9, exec_meta) + pb_field_bytes(12, out_sym)
        upd_ar_req = (
            pb_field_str(1, "public")
            + pb_field_bytes(2, ac_key_dig)
            + pb_field_bytes(3, ar_proto)
            + pb_field_varint(5, 1)
        )
        st, msg, _, _, _ = grpc_tls_call(
            18443,
            ca_cert_path,
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
            [upd_ar_req],
            extra_headers=auth_hdr,
        )
        assert st == 0, f"UpdateActionResult failed: {st} {msg}"

        def verify_reapi_surface():
            read_req = pb_field_str(1, f"public/blobs/{reapi_big_sha}/{reapi_big_sz}")
            st, msg, r_frames, _, _ = grpc_tls_call(
                18443,
                ca_cert_path,
                "/google.bytestream.ByteStream/Read",
                [read_req],
            )
            assert st == 0 and len(r_frames) >= 3, f"expected multi-frame ByteStream/Read, got st={st} frames={len(r_frames)} msg={msg}"
            assembled = bytearray()
            for rf in r_frames:
                rf_fields = dict((k, v) for k, _, v in pb_parse(rf))
                chunk = rf_fields.get(10, b"")
                assert len(chunk) <= 2 * 1024 * 1024, f"ReadResponse chunk exceeded 2 MiB: {len(chunk)}"
                assembled.extend(chunk)
            assert len(assembled) == reapi_big_sz and hashlib.sha256(assembled).hexdigest() == reapi_big_sha

            get_ar_req = pb_field_str(1, "public") + pb_field_bytes(2, ac_key_dig) + pb_field_varint(6, 1)
            st, msg, ar_frames, _, _ = grpc_tls_call(
                18443,
                ca_cert_path,
                "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
                [get_ar_req],
            )
            assert st == 0 and len(ar_frames) == 1, f"GetActionResult failed: {st} {msg}"
            ar_parsed = pb_parse(ar_frames[0])
            syms = [
                dict((sk, sv) for sk, _, sv in pb_parse(v))
                for k, _, v in ar_parsed if k == 12
            ]
            assert len(syms) == 1 and syms[0][1] == b"bin/latest" and syms[0][2] == b"../libexec/tool", syms
            metas = [
                dict((mk, mv) for mk, _, mv in pb_parse(v))
                for k, _, v in ar_parsed if k == 9
            ]
            assert len(metas) == 1 and metas[0][1] == b"e2e-vm-worker", metas

        verify_reapi_surface()

        # (3c) OCI v1.1 surface: Content-Range upload + 416 on mismatch + Range 206 download.
        oci_hdrs = WORK / "oci-start.hdr"
        code, _, _ = curl_req("POST", f"{gw_url}/v2/library/app/blobs/uploads/", headers=auth_hdr, hdr_file=oci_hdrs)
        assert code == 202, f"OCI start upload failed: {code}"
        oci_loc = ""
        for line in oci_hdrs.read_text().splitlines():
            if line.lower().startswith("location:"):
                oci_loc = line.split(":", 1)[1].strip()
        assert oci_loc, oci_hdrs.read_text()
        oci_upload_url = oci_loc if oci_loc.startswith("https://") else f"{gw_url}{oci_loc}"

        oci_p1 = b"0123456789"
        oci_p2 = b"abcdefghijklmno"
        oci_blob = oci_p1 + oci_p2
        oci_digest = "sha256:" + hashlib.sha256(oci_blob).hexdigest()

        code, _, _ = curl_req(
            "PATCH",
            oci_upload_url,
            headers=auth_hdr + [("Content-Range", f"0-{len(oci_p1) - 1}")],
            data_bytes=oci_p1,
        )
        assert code == 202, f"OCI PATCH 1 failed: {code}"

        # Mismatched/replayed Content-Range MUST return 416.
        code, _, _ = curl_req(
            "PATCH",
            oci_upload_url,
            headers=auth_hdr + [("Content-Range", f"0-{len(oci_p1) - 1}")],
            data_bytes=oci_p1,
        )
        assert code == 416, f"expected 416 on mismatched OCI Content-Range, got {code}"

        code, _, _ = curl_req(
            "PATCH",
            oci_upload_url,
            headers=auth_hdr + [("Content-Range", f"{len(oci_p1)}-{len(oci_blob) - 1}")],
            data_bytes=oci_p2,
        )
        assert code == 202, f"OCI PATCH 2 failed: {code}"

        sep = "&" if "?" in oci_upload_url else "?"
        code, _, _ = curl_req("PUT", f"{oci_upload_url}{sep}digest={oci_digest}", headers=auth_hdr, data_bytes=b"")
        assert code == 201, f"OCI PUT finalize failed: {code}"

        def verify_oci_surface():
            code, _, partial = curl_req(
                "GET",
                f"{gw_url}/v2/library/app/blobs/{oci_digest}",
                headers=[("Range", "bytes=4-15")],
            )
            assert code == 206 and partial == oci_blob[4:16], (code, partial)

        verify_oci_surface()

        # (3d) Actions v2 surface: Twirp CreateCacheEntry -> absolute SAS URLs without
        #      Terrane-Proof/Authorization -> Finalize -> GetCacheEntryDownloadURL -> Range 206!
        actions_key = "vm-e2e-actions-key-v1"
        actions_ver = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        code, _, create_body = curl_req(
            "POST",
            f"{gw_url}/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry",
            headers=auth_hdr + [("Content-Type", "application/json")],
            data_bytes=json.dumps({"key": actions_key, "version": actions_ver}).encode("utf-8"),
        )
        assert code == 200, (code, create_body)
        create_json = json.loads(create_body)
        assert create_json.get("ok") is True, create_json
        sas_upload_url = create_json["signed_upload_url"]
        assert sas_upload_url.startswith(f"{gw_url}/_terrane/actions-upload/"), sas_upload_url

        act_p1 = b"ACTIONS-BLOCK-ONE-"
        act_p2 = b"ACTIONS-BLOCK-TWO!"
        act_full = act_p1 + act_p2
        # Upload blocks + blocklist to absolute SAS URL with NO Authorization or Terrane-Proof.
        code, _, _ = curl_req("PUT", f"{sas_upload_url}?comp=block&blockid=blk1", data_bytes=act_p1)
        assert code == 201, f"Actions PUT blk1 failed: {code}"
        code, _, _ = curl_req("PUT", f"{sas_upload_url}?comp=block&blockid=blk2", data_bytes=act_p2)
        assert code == 201, f"Actions PUT blk2 failed: {code}"
        blocklist_xml = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b"<BlockList><Latest>blk1</Latest><Latest>blk2</Latest></BlockList>"
        )
        code, _, _ = curl_req("PUT", f"{sas_upload_url}?comp=blocklist", data_bytes=blocklist_xml)
        assert code == 201, f"Actions PUT blocklist failed: {code}"

        code, _, fin_body = curl_req(
            "POST",
            f"{gw_url}/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload",
            headers=auth_hdr + [("Content-Type", "application/json")],
            data_bytes=json.dumps({"key": actions_key, "version": actions_ver, "size_bytes": len(act_full)}).encode("utf-8"),
        )
        assert code == 200 and json.loads(fin_body).get("ok") is True, (code, fin_body)

        def verify_actions_surface():
            code, _, dl_body = curl_req(
                "POST",
                f"{gw_url}/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL",
                headers=[("Content-Type", "application/json")],
                data_bytes=json.dumps({"key": actions_key, "version": actions_ver}).encode("utf-8"),
            )
            assert code == 200, (code, dl_body)
            dl_json = json.loads(dl_body)
            assert dl_json.get("ok") is True, dl_json
            sas_dl_url = dl_json["signed_download_url"]
            assert sas_dl_url.startswith(f"{gw_url}/_terrane/actions-download/"), sas_dl_url
            code, _, partial = curl_req("GET", sas_dl_url, headers=[("Range", "bytes=8-25")])
            assert code == 206 and partial == act_full[8:26], (code, partial)

        verify_actions_surface()

        # Restart terraned cleanly and re-verify ALL 4 mounted surfaces persist across restart!
        stop_terraned(terraned_proc)
        terraned_proc = start_terraned(gw_cfg, 18443)
        verify_nix_surface()
        verify_reapi_surface()
        verify_oci_surface()
        verify_actions_surface()

        # ---- 4. Full CLI workflow over live HTTPS terraned ----
        tree1 = WORK / "tree1"
        (tree1 / "dir").mkdir(parents=True)
        (tree1 / "a.txt").write_text("alpha\n")
        (tree1 / "dir" / "b.txt").write_text("beta\n")

        c1 = json.loads(
            run_terrane(
                "commit", "--store", gw_url, "--token", str(admin_bundle),
                "--ref", "heads/main", "--message", "first-https-commit",
                str(tree1), "--json",
            ).stdout
        )
        assert c1["seq"] >= 1, c1

        # Read-only attenuated token MUST be refused on write.
        ro_write = run_terrane(
            "commit", "--store", gw_url, "--token", str(ro_bundle),
            "--ref", "heads/main", "--message", "forbidden-write",
            str(tree1), "--json",
            check=False,
        )
        assert ro_write.returncode != 0, "read-only token unexpectedly permitted commit"

        tree2 = WORK / "tree2"
        (tree2 / "dir").mkdir(parents=True)
        (tree2 / "a.txt").write_text("alpha-v2\n")
        (tree2 / "dir" / "b.txt").write_text("beta\n")
        (tree2 / "c.txt").write_text("gamma\n")

        c2 = json.loads(
            run_terrane(
                "commit", "--store", gw_url, "--token", str(admin_bundle),
                "--ref", "heads/main", "--message", "second-https-commit",
                str(tree2), "--json",
            ).stdout
        )
        assert c2["seq"] == c1["seq"] + 1, (c1, c2)

        # Provenance-caveated ro_bundle MUST be refused when no matching selector is supplied.
        ro_unsel = run_terrane(
            "log", "--store", gw_url, "--token", str(ro_bundle), "heads/main", "--json",
            check=False,
        )
        assert ro_unsel.returncode != 0, "provenance-caveated token unexpectedly succeeded without matching --selector"

        ro_sel = "tier:1:origin.env=vm"
        log_out = json.loads(
            run_terrane(
                "log", "--store", gw_url, "--token", str(ro_bundle),
                "--selector", ro_sel, "heads/main", "--json",
            ).stdout
        )
        assert len(log_out["commits"]) == 2, log_out
        assert {row["commit"] for row in log_out["commits"]} == {c1["commit"], c2["commit"]}, log_out

        run_terrane("tag", "--store", gw_url, "--token", str(admin_bundle), "v1.0", "heads/main", "--json")
        run_terrane(
            "fork", "--store", gw_url, "--token", str(admin_bundle),
            "--from", "heads/main", "heads/feature", "--json",
        )

        for ref_name in ("heads/main", "heads/feature", "tags/v1.0"):
            st_out = json.loads(
                run_terrane(
                    "status", "--store", gw_url, "--token", str(ro_bundle),
                    "--selector", ro_sel, "--ref", ref_name, "--json",
                ).stdout
            )
            assert st_out["target"] == c2["commit"], (ref_name, st_out)

        # Diverge heads/feature and heads/main with non-conflicting files, then three-way merge.
        tree_feat = WORK / "tree-feat"
        (tree_feat / "dir").mkdir(parents=True)
        (tree_feat / "a.txt").write_text("alpha-v2\n")
        (tree_feat / "dir" / "b.txt").write_text("beta\n")
        (tree_feat / "c.txt").write_text("gamma\n")
        (tree_feat / "feature.txt").write_text("from-feature\n")
        run_terrane(
            "commit", "--store", gw_url, "--token", str(admin_bundle),
            "--ref", "heads/feature", "--message", "feature-commit",
            str(tree_feat), "--json",
        )

        tree_main = WORK / "tree-main"
        (tree_main / "dir").mkdir(parents=True)
        (tree_main / "a.txt").write_text("alpha-v2\n")
        (tree_main / "dir" / "b.txt").write_text("beta\n")
        (tree_main / "c.txt").write_text("gamma\n")
        (tree_main / "main-only.txt").write_text("from-main\n")
        run_terrane(
            "commit", "--store", gw_url, "--token", str(admin_bundle),
            "--ref", "heads/main", "--message", "main-diverge-commit",
            str(tree_main), "--json",
        )

        merged = json.loads(
            run_terrane(
                "merge", "--store", gw_url, "--token", str(admin_bundle),
                "--ref", "heads/main", "--message", "merge-feature-into-main",
                "heads/feature", "--json",
            ).stdout
        )
        assert merged["commit"] != c2["commit"], merged

        merged_checkout = WORK / "checkout-https-merged"
        run_terrane(
            "checkout", "--store", gw_url, "--token", str(ro_bundle),
            "--selector", ro_sel, "heads/main", str(merged_checkout),
        )
        assert (merged_checkout / "a.txt").read_text() == "alpha-v2\n"
        assert (merged_checkout / "dir" / "b.txt").read_text() == "beta\n"
        assert (merged_checkout / "c.txt").read_text() == "gamma\n"
        assert (merged_checkout / "feature.txt").read_text() == "from-feature\n"
        assert (merged_checkout / "main-only.txt").read_text() == "from-main\n"

        # ---- 4b. Push > 64 MiB cumulative packs + > 128 MiB single object, restart terraned, verify 0 404s ----
        # Push 5 distinct 15 MiB commits (75 MiB cumulative packs, past the old 64 MiB PackLruCache cliff).
        large_refs = []
        for idx in range(5):
            ltree = WORK / f"large-pack-{idx}"
            ltree.mkdir(parents=True, exist_ok=True)
            f_path = ltree / f"blob-{idx}.bin"
            h = hashlib.sha256()
            with open(f_path, "wb") as f:
                for _ in range(15):
                    blk = os.urandom(1024 * 1024)
                    f.write(blk)
                    h.update(blk)
            ref_name = f"heads/large-pack-{idx}"
            run_terrane(
                "commit", "--store", gw_url, "--token", str(admin_bundle),
                "--ref", ref_name, "--message", f"large-pack-{idx}",
                str(ltree), "--json",
            )
            large_refs.append((ref_name, f"blob-{idx}.bin", h.hexdigest()))
            f_path.unlink()

        # Push a single 130 MiB (> 128 MiB) incompressible object!
        giant_tree = WORK / "giant-tree"
        giant_tree.mkdir(parents=True, exist_ok=True)
        giant_path = giant_tree / "giant-130m.bin"
        giant_hasher = hashlib.sha256()
        with open(giant_path, "wb") as f:
            for _ in range(130):
                blk = os.urandom(1024 * 1024)
                f.write(blk)
                giant_hasher.update(blk)
        giant_sha = giant_hasher.hexdigest()
        run_terrane(
            "commit", "--store", gw_url, "--token", str(admin_bundle),
            "--ref", "heads/giant-130m", "--message", "giant-130m",
            str(giant_tree), "--json",
        )
        giant_path.unlink()

        # Confirm cumulative pack bytes on disk exceed 64 MiB + 128 MiB (> 192 MiB).
        pack_files = list((STORE_DIR / "objects" / "d_public").rglob("*.pack.obj"))
        total_pack_bytes = sum(p.stat().st_size for p in pack_files)
        assert total_pack_bytes > 192 * 1024 * 1024, (len(pack_files), total_pack_bytes)

        # Restart terraned cleanly and clear client pack cache, then verify 100% read integrity with zero 404s.
        stop_terraned(terraned_proc)
        terraned_proc = start_terraned(gw_cfg, 18443)
        if (PACK_CACHE / "public").exists():
            for pf in (PACK_CACHE / "public").glob("*.pack"):
                pf.unlink()

        for ref_name, fname, expected_sha in large_refs:
            out_dir = WORK / f"verify-{ref_name.replace('/', '-')}"
            run_terrane(
                "checkout", "--store", gw_url, "--token", str(ro_bundle),
                "--selector", ro_sel, ref_name, str(out_dir),
            )
            h = hashlib.sha256()
            with open(out_dir / fname, "rb") as f:
                while True:
                    b = f.read(1024 * 1024)
                    if not b:
                        break
                    h.update(b)
            assert h.hexdigest() == expected_sha, (ref_name, h.hexdigest(), expected_sha)
            (out_dir / fname).unlink()

        giant_out = WORK / "verify-giant-130m"
        run_terrane(
            "checkout", "--store", gw_url, "--token", str(ro_bundle),
            "--selector", ro_sel, "heads/giant-130m", str(giant_out),
        )
        h = hashlib.sha256()
        total_read = 0
        with open(giant_out / "giant-130m.bin", "rb") as f:
            while True:
                b = f.read(1024 * 1024)
                if not b:
                    break
                h.update(b)
                total_read += len(b)
        assert total_read == 130 * 1024 * 1024 and h.hexdigest() == giant_sha, (total_read, h.hexdigest(), giant_sha)
        (giant_out / "giant-130m.bin").unlink()

        # Verify /healthz (JSON) and /metrics (Prometheus text) outside /v1/.
        code, _, hz_bytes = curl_req("GET", f"{gw_url}/healthz")
        assert code == 200, code
        healthz = json.loads(hz_bytes)
        assert healthz["status"] == "ok", healthz
        assert healthz["packs"] >= 6 and healthz["wal_segments"] >= 8, healthz

        code, _, metrics_bytes = curl_req("GET", f"{gw_url}/metrics")
        assert code == 200, code
        metrics_body = metrics_bytes.decode("utf-8")
        assert "terrane_gateway_requests_total" in metrics_body, metrics_body
        assert "terrane_surface_requests_total" in metrics_body, metrics_body

        # ---- 5. Live terrane-compact --once -> L1 manifest + Snapshot + Timestamp + Hotcache! ----
        wait_remaining = (genesis_compact_at + 3.5) - time.monotonic()
        if wait_remaining > 0:
            time.sleep(wait_remaining)
        compact_res = json.loads(
            subprocess.run(
                [
                    f"{TERRANE_BIN}/terrane-compact",
                    "--store", store_url,
                    "--domain", "public",
                    "--issuer-key", issuer_pub_hex,
                    "--snapshot-key-file", str(snapshot_seed),
                    "--ts-key-file", str(ts_seed),
                    "--once",
                    "--json",
                ],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        )
        assert compact_res["compacted"] is True, compact_res

        manifest_seen = False
        manifest_deadline = time.monotonic() + 10.0
        while time.monotonic() < manifest_deadline:
            st_l1 = json.loads(
                run_terrane(
                    "status", "--store", gw_url, "--token", str(ro_bundle),
                    "--selector", ro_sel, "--ref", "heads/main", "--json",
                ).stdout
            )
            if st_l1.get("manifest") is not None and st_l1["manifest"]["seq"] >= 2:
                manifest_seen = True
                break
            time.sleep(0.25)
        assert manifest_seen, "terraned did not serve L1 manifest via GET /v1/public/catalog/_manifest"

        # Provenance: endorse heads/main with QA quorum key and resolve via --selector!
        endorsed = json.loads(
            run_terrane(
                "endorse", "heads/main",
                "--label", "qa=passed",
                "--key", str(endorser_seed),
                "--expires", str(now_ts + 7200),
                "--store", gw_url,
                "--token", str(admin_bundle),
                "--json",
            ).stdout
        )
        assert endorsed["id"].startswith("blake3:"), endorsed

        sel_status = json.loads(
            run_terrane(
                "status", "--store", gw_url, "--token", str(admin_bundle),
                "--ref", "heads/main",
                "--selector", "tier:1:endorsed.qa=passed",
                "--json",
            ).stdout
        )
        assert sel_status["target"] == merged["commit"], sel_status

        # Cross-domain promotion + recall deny-overrides + blocked recall laundering.
        priv_tree = WORK / "priv-tree"
        priv_tree.mkdir(parents=True)
        (priv_tree / "release.txt").write_text("promoted-artifact\n")
        priv_c = json.loads(
            run_terrane(
                "commit", "--store", store_url, "--domain", "team",
                "--ref", "heads/release", "--message", "team-release",
                str(priv_tree), "--json",
            ).stdout
        )
        promoted = json.loads(
            run_terrane(
                "promote", "heads/release",
                "--domain", "team", "--into", "public", "--target", "heads/promoted",
                "--store", store_url, "--json",
            ).stdout
        )
        assert promoted["promoted"] == priv_c["commit"], promoted

        tainted_tree = WORK / "tainted-tree"
        tainted_tree.mkdir(parents=True)
        (tainted_tree / "bad.txt").write_text("recalled-payload\n")
        tainted_c = json.loads(
            run_terrane(
                "commit", "--store", store_url, "--domain", "team",
                "--ref", "heads/tainted", "--message", "tainted-build",
                str(tainted_tree), "--json",
            ).stdout
        )
        recall_res = json.loads(
            run_terrane(
                "recall", "content", tainted_c["commit"],
                "--domain", "team", "--reason", "cve-block-test",
                "--store", store_url, "--json",
            ).stdout
        )
        assert recall_res["kind"] == "content", recall_res

        tainted_st = json.loads(
            run_terrane(
                "status", "--store", store_url, "--domain", "team",
                "--ref", "heads/tainted", "--json",
            ).stdout
        )
        assert tainted_st["target"] is None, f"recalled commit remained visible: {tainted_st}"

        launder = run_terrane(
            "promote", "heads/tainted",
            "--domain", "team", "--into", "public", "--target", "heads/laundered",
            "--store", store_url, "--json",
            check=False,
        )
        assert launder.returncode != 0, "promote unexpectedly laundered a recalled commit"

        gw_diff = json.loads(
            run_terrane(
                "diff", "--store", gw_url, "--token", str(ro_bundle),
                c1["commit"], c2["commit"], "--json",
            ).stdout
        )
        assert gw_diff["changes"], gw_diff

        for pack_file in (PACK_CACHE / "public").glob("*.pack"):
            pack_file.unlink()
        cold_checkout = WORK / "checkout-https-cold"
        run_terrane(
            "checkout", "--store", gw_url, "--token", str(ro_bundle),
            "--selector", ro_sel, "tags/v1.0", str(cold_checkout),
        )
        assert (cold_checkout / "a.txt").read_text() == "alpha-v2\n"
        assert (cold_checkout / "dir" / "b.txt").read_text() == "beta\n"
        assert (cold_checkout / "c.txt").read_text() == "gamma\n"

        # Multi-replica refresh_from_store: write a WAL commit directly to the backing store.
        tree3 = WORK / "tree3"
        tree3.mkdir(parents=True)
        (tree3 / "replica.txt").write_text("from-peer-replica\n")
        c3 = json.loads(
            run_terrane(
                "commit", "--store", store_url, "--token", str(admin_bundle),
                "--ref", "heads/replica2", "--message", "peer-replica-write",
                str(tree3), "--json",
            ).stdout
        )
        refreshed = False
        refresh_deadline = time.monotonic() + 10.0
        while time.monotonic() < refresh_deadline:
            st = json.loads(
                run_terrane(
                    "status", "--store", gw_url, "--token", str(ro_bundle),
                    "--selector", ro_sel, "--ref", "heads/replica2", "--json",
                ).stdout
            )
            if st["target"] == c3["commit"]:
                refreshed = True
                break
            time.sleep(0.25)
        assert refreshed, "terraned periodic refresh_from_store did not pick up peer WAL write"
    finally:
        stop_terraned(terraned_proc)

    # ---- 6. Live terrane-job multi-shard map, forced mid-shard failure, WAL checkpoint resume, and fold ----
    job_store = WORK / "job-store"
    job_store_url = f"file://{job_store}"
    run_terrane("init", "--store", job_store_url, "--json")
    job_src = WORK / "job-src"
    job_src.mkdir(parents=True)
    for name in ("k1", "k2", "k3", "k4"):
        (job_src / name).write_text(f"val-{name}\n")
    job_base = json.loads(
        run_terrane(
            "commit", "--store", job_store_url, "--ref", "heads/base",
            "--message", "job-base", str(job_src), "--json",
        ).stdout
    )["commit"]

    worker_script = WORK / "flaky-worker.py"
    fail_marker = WORK / "failed-once"
    worker_log = WORK / "worker-keys.log"
    worker_script.write_text(
        "import os, pathlib, sys\n"
        "key = os.environ['TERRANE_KEY']\n"
        f"marker = pathlib.Path({str(fail_marker)!r})\n"
        f"log = pathlib.Path({str(worker_log)!r})\n"
        "if key == 'k2' and not marker.exists():\n"
        "    marker.write_text('tripped')\n"
        "    sys.exit(42)\n"
        "with log.open('a') as f:\n"
        "    f.write(f'{key}\\n')\n"
    )
    os.chmod(worker_script, 0o755)

    first_shard0 = subprocess.run(
        [
            f"{TERRANE_BIN}/terrane-job", "--store", job_store_url,
            "--job", "demo", "--base", job_base, "--shards", "2", "--shard", "0",
            "--key-file", str(issuer_seed), "--",
            "${pkgs.python3}/bin/python3", str(worker_script),
        ],
        capture_output=True,
        text=True,
    )
    assert first_shard0.returncode != 0, (first_shard0.returncode, first_shard0.stdout, first_shard0.stderr)
    assert "saved cursor 1" in first_shard0.stderr, first_shard0.stderr
    assert fail_marker.exists()

    resumed_shard0 = json.loads(
        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane-job", "--store", job_store_url,
                "--job", "demo", "--base", job_base, "--shards", "2", "--shard", "0",
                "--key-file", str(issuer_seed), "--json", "--",
                "${pkgs.python3}/bin/python3", str(worker_script),
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    assert resumed_shard0["cursor"] == 2, resumed_shard0

    shard1 = json.loads(
        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane-job", "--store", job_store_url,
                "--job", "demo", "--base", job_base, "--shards", "2", "--shard", "1",
                "--key-file", str(issuer_seed), "--json", "--",
                "${pkgs.python3}/bin/python3", str(worker_script),
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    assert shard1["cursor"] == 2, shard1

    folded = json.loads(
        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane-job", "--store", job_store_url,
                "--job", "demo", "--base", job_base, "--shards", "2",
                "--fold", "--into", "heads/folded", "--key-file", str(issuer_seed), "--json",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    assert folded["totalShards"] == 2 and folded["into"] == "heads/folded", folded
    assert worker_log.read_text().splitlines() == ["k1", "k2", "k3", "k4"], worker_log.read_text()

    # ---- 7a. Orphan-file reclamation on primary store while preserving live public + private/team packs ----
    packs_root = STORE_DIR / "objects" / "d_public" / "d_packs"
    orphan_dir = packs_root / "d_aa"
    orphan_dir.mkdir(parents=True, exist_ok=True)
    orphan_pack = orphan_dir / ("f_" + "a" * 64 + "-" + "b" * 32 + ".pack.obj")
    orphan_pack.write_bytes(b"orphaned-pack-without-index")
    orphan_idx = orphan_dir / ("f_" + "a" * 64 + "-" + "c" * 32 + ".idx.obj")
    orphan_idx.write_bytes(b"orphaned-index-without-pack")
    aged = time.time() - 100000
    os.utime(orphan_pack, (aged, aged))
    os.utime(orphan_idx, (aged, aged))

    gc_res = subprocess.run(
        [
            f"{TERRANE_BIN}/terrane-gc",
            "--fs-root", str(STORE_DIR),
            "--issuer-key", issuer_pub_hex,
            "--snapshot-key", snapshot_pub_hex,
            "--once",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    gc_out = gc_res.stdout + gc_res.stderr
    assert "completed Terrane catalog GC cycle" in gc_out, gc_out
    assert "orphan_files=2" in gc_out, gc_out
    assert "packs_tombstoned=0" in gc_out, gc_out
    assert not orphan_idx.exists(), "terrane-gc failed to delete unpaired aged .idx file"
    tombstone = (
        STORE_DIR / "objects" / "d_gc" / "d_trash" / "d_public"
        / ("f_" + "a" * 64 + "-" + "b" * 32 + ".obj")
    )
    assert tombstone.is_file(), f"terrane-gc failed to tombstone unpaired aged .pack at {tombstone}"

    team_status = json.loads(
        run_terrane(
            "status", "--store", store_url, "--domain", "team",
            "--ref", "heads/release", "--json",
        ).stdout
    )
    assert team_status["target"] == priv_c["commit"], team_status

    post_gc_out = WORK / "post-gc-checkout"
    run_terrane("checkout", "--store", store_url, "heads/main", str(post_gc_out))
    assert (post_gc_out / "a.txt").read_text() == "alpha-v2\n"
    assert (post_gc_out / "c.txt").read_text() == "gamma\n"
    assert (post_gc_out / "feature.txt").read_text() == "from-feature\n"
    assert (post_gc_out / "main-only.txt").read_text() == "from-main\n"

    # ---- 7b. Real quota_bytes + idle_ttl eviction in terrane-compact + live-pack reclamation in terrane-gc ----
    ret_store = WORK / "retention-store"
    ret_store_url = f"file://{ret_store}"
    ret_init = json.loads(run_terrane("init", "--store", ret_store_url, "--json").stdout)
    ret_cat_id = ret_init["catalogId"]

    ret_cfg = WORK / "retention.toml"
    ret_cfg.write_text(
        f'issuers = ["{issuer_pub_hex}"]\n'
        f'ipcDir = "{WORK}/ret-ipc"\n'
        "\n"
        "[[tiers]]\n"
        'kind = "directory"\n'
        f'location = "{ret_store_url}"\n'
        "home = true\n"
        "\n"
        "[[exposures]]\n"
        'view = "heads/surface/oci"\n'
        'domain = "public"\n'
        'surface = "oci"\n'
        'endpoint = "https://127.0.0.1:18444/oci"\n'
        'reader = "following"\n'
        'writer = "manual"\n'
        f'tokenFile = "{admin_bundle}"\n'
        "retention = 2\n"
        "quotaBytes = 262144\n"
        "\n"
        "[timing]\n"
        "writerTtl = 1\n"
        "readerTtl = 1\n"
        "listLag = 0\n"
        "grace = 2\n"
        "variantTtl = 2\n"
        "\n"
        "[gateway]\n"
        'address = "127.0.0.1:18444"\n'
        'publicUrl = "https://127.0.0.1:18444"\n'
        f'tlsCert = "{cert_path}"\n'
        f'tlsKey = "{key_path}"\n'
        f'surfaceBearerTokens = "{bearer_file}"\n'
        "maxPack = 134217728\n"
        "\n"
        "[catalog]\n"
        f'catalogId = "{ret_cat_id}"\n'
        f'snapshotKeys = ["{snapshot_pub_hex}"]\n'
        f'tsKeys = ["{ts_pub_hex}"]\n'
        "compactLeaseTerm = 4\n"
        "compactLeaseMargin = 1\n"
        "\n"
        "[compactor]\n"
        'holder = "ret-compact"\n'
        f'snapshotKeyFile = "{snapshot_seed}"\n'
        f'tsKeyFile = "{ts_seed}"\n'
        "pollSeconds = 1\n"
        "timestampTtl = 60\n"
        "bloomBits = 4096\n"
        "\n"
        "[gc]\n"
        'holder = "ret-gc"\n'
        "leaseTerm = 4\n"
        "leaseMargin = 1\n"
        "sweepSeconds = 1\n"
    )

    ret_gw = start_terraned(ret_cfg, 18444)
    try:
        # Upload 4 distinct 200 KiB blobs (~800 KiB total > 256 KiB quotaBytes) to OCI surface.
        for i in range(4):
            blob = os.urandom(200 * 1024)
            dig = "sha256:" + hashlib.sha256(blob).hexdigest()
            hdr_f = WORK / f"ret-oci-{i}.hdr"
            code, _, _ = curl_req(
                "POST",
                f"https://127.0.0.1:18444/v2/evict/repo/blobs/uploads/?digest={dig}",
                headers=auth_hdr + [("Content-Type", "application/octet-stream")],
                data_bytes=blob,
                hdr_file=hdr_f,
            )
            assert code == 201, f"retention OCI monolithic upload {i} failed: {code}"
            time.sleep(0.05)
    finally:
        stop_terraned(ret_gw)

    def pack_inventory(store_root):
        pdir = store_root / "objects" / "d_public"
        if not pdir.exists():
            return 0, 0
        packs = [p for p in pdir.rglob("f_*.pack.obj") if p.is_file()]
        return len(packs), sum(p.stat().st_size for p in packs)

    # First compaction folds all 4 OCI blobs (~800 KiB) into L1 manifest seq=1 and
    # immediately enforces quotaBytes=262144, evicting the oldest over-quota variants.
    c_ret1 = json.loads(
        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane-compact",
                "--config", str(ret_cfg),
                "--domain", "public",
                "--retention-interval-secs", "0",
                "--once",
                "--json",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    assert c_ret1["compacted"] is True, c_ret1
    assert c_ret1["variantsEvicted"] >= 2, f"expected quotaBytes eviction in c_ret1, got {c_ret1}"

    before_packs, before_bytes = pack_inventory(ret_store)
    assert before_packs >= 4 and before_bytes > 700 * 1024, (before_packs, before_bytes)

    # Sleep past idle_ttl=2s and compactLeaseTerm=4s so retention sweeps evict the remaining idle variant into L1 seq=2!
    time.sleep(5.0)
    c_ret2 = json.loads(
        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane-compact",
                "--config", str(ret_cfg),
                "--domain", "public",
                "--retention-interval-secs", "0",
                "--once",
                "--json",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    assert c_ret2["variantsEvicted"] >= 1 and c_ret2["recordsRetained"] == 0, (
        f"expected idle_ttl eviction of remaining OCI variant in c_ret2, got {c_ret2}"
    )
    assert c_ret1["variantsEvicted"] + c_ret2["variantsEvicted"] >= 4, (c_ret1, c_ret2)

    # Age past grace=2s + variantTtl=2s, then run terrane-gc cycles:
    # cycle 1 drains old WALs & deletes superseded manifest seq=1;
    # cycle 2 tombstones now-unreachable packs;
    # sleep > leaseTerm=4s (also > grace=2s);
    # cycle 3 permanently deletes tombstoned packs!
    time.sleep(3.0)
    gc_logs = []
    for step in range(3):
        res = subprocess.run(
            [
                f"{TERRANE_BIN}/terrane-gc",
                "--config", str(ret_cfg),
                "--fs-root", str(ret_store),
                "--once",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, f"terrane-gc step {step} failed ({res.returncode}): {res.stdout}\n{res.stderr}"
        gc_logs.append(res.stdout + res.stderr)
        if step < 2:
            time.sleep(5.0)

    after_packs, after_bytes = pack_inventory(ret_store)
    assert any("packs_tombstoned=" in log and "packs_tombstoned=0" not in log for log in gc_logs), gc_logs
    assert any("packs_deleted=" in log and "packs_deleted=0" not in log for log in gc_logs), gc_logs
    assert after_packs < before_packs and after_bytes < before_bytes, (
        f"live packs did not shrink after quota_bytes+idle_ttl eviction + GC: "
        f"before=({before_packs}, {before_bytes}) after=({after_packs}, {after_bytes}) logs={gc_logs}"
    )

    # ---- 8. Instantiate and execute pkgs.terrane-edge-dist (index.wasm + shim.mjs) in AOS pkgs.nodejs! ----
    wasm_path = EDGE_DIST / "index.wasm"
    shim_path = EDGE_DIST / "shim.mjs"
    assert wasm_path.is_file() and shim_path.is_file(), list(EDGE_DIST.iterdir())

    sample_pack_file = next(
        p for p in (STORE_DIR / "objects" / "d_public").rglob("f_*.pack.obj") if p.is_file()
    )
    # Reconstruct logical pack digest (`blake3:<64-hex>`) from `f_<id>-<nonce>.pack.obj`.
    sample_pack_id = "blake3:" + sample_pack_file.name[2:].split("-", 1)[0]
    assert len(sample_pack_id) == len("blake3:") + 64, sample_pack_file.name

    edge_loader = WORK / "edge-loader.mjs"
    edge_loader.write_text(
        "import { register } from 'node:module';\n"
        "\n"
        "const hooksCode = `\n"
        "import { fileURLToPath } from 'node:url';\n"
        "\n"
        "export async function resolve(specifier, context, nextResolve) {\n"
        "  if (specifier === 'cloudflare:workers') {\n"
        "    return { url: 'terrane-test:cloudflare-workers', shortCircuit: true };\n"
        "  }\n"
        "  if (specifier === 'cloudflare:sockets') {\n"
        "    return { url: 'terrane-test:cloudflare-sockets', shortCircuit: true };\n"
        "  }\n"
        "  if (specifier.endsWith('.wasm')) {\n"
        "    const resolved = await nextResolve(specifier, context);\n"
        "    return { url: resolved.url + '?wasm-module', shortCircuit: true };\n"
        "  }\n"
        "  return nextResolve(specifier, context);\n"
        "}\n"
        "\n"
        "export async function load(url, context, nextLoad) {\n"
        "  if (url === 'terrane-test:cloudflare-workers') {\n"
        "    return {\n"
        "      format: 'module',\n"
        "      shortCircuit: true,\n"
        "      source: 'export class WorkerEntrypoint { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }',\n"
        "    };\n"
        "  }\n"
        "  if (url === 'terrane-test:cloudflare-sockets') {\n"
        "    return { format: 'module', shortCircuit: true, source: 'export function connect() { throw new Error(\"unsupported\"); }' };\n"
        "  }\n"
        "  if (url.endsWith('?wasm-module')) {\n"
        "    const filePath = fileURLToPath(url.slice(0, -'?wasm-module'.length));\n"
        "    return {\n"
        "      format: 'module',\n"
        "      shortCircuit: true,\n"
        "      source: 'import { readFileSync } from \"node:fs\"; export default new WebAssembly.Module(readFileSync(' + JSON.stringify(filePath) + '));',\n"
        "    };\n"
        "  }\n"
        "  return nextLoad(url, context);\n"
        "}\n"
        "`;\n"
        "register('data:text/javascript,' + encodeURIComponent(hooksCode));\n"
    )

    edge_runner = WORK / "edge-runner.mjs"
    edge_runner.write_text(
        "import assert from 'node:assert/strict';\n"
        "import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';\n"
        "import https from 'node:https';\n"
        "import { join } from 'node:path';\n"
        f"import Entrypoint from {json.dumps(str(shim_path))};\n"
        "\n"
        f"const OBJECTS_ROOT = {json.dumps(str(STORE_DIR / 'objects'))};\n"
        f"const SAMPLE_PACK = {json.dumps(sample_pack_id)};\n"
        f"const TLS_CERT = readFileSync({json.dumps(str(cert_path))});\n"
        f"const TLS_KEY = readFileSync({json.dumps(str(key_path))});\n"
        "\n"
        "function keyToFsPath(key) {\n"
        "  const parts = key.split('/').filter(Boolean);\n"
        "  const leaf = parts.pop();\n"
        "  return join(OBJECTS_ROOT, ...parts.map((p) => 'd_' + p), 'f_' + leaf + '.obj');\n"
        "}\n"
        "\n"
        "function walkKeys(dir, segs, out) {\n"
        "  if (!existsSync(dir)) return;\n"
        "  for (const ent of readdirSync(dir, { withFileTypes: true })) {\n"
        "    if (ent.isDirectory() && ent.name.startsWith('d_')) {\n"
        "      walkKeys(join(dir, ent.name), [...segs, ent.name.slice(2)], out);\n"
        "    } else if (ent.isFile() && ent.name.startsWith('f_') && ent.name.endsWith('.obj')) {\n"
        "      const leaf = ent.name.slice(2, -4);\n"
        "      out.push([...segs, leaf].join('/'));\n"
        "    }\n"
        "  }\n"
        "}\n"
        "\n"
        "class R2Bucket {\n"
        "  async get(key) {\n"
        "    const p = keyToFsPath(key);\n"
        "    if (!existsSync(p)) return null;\n"
        "    const buf = readFileSync(p);\n"
        "    return {\n"
        "      key,\n"
        "      size: statSync(p).size,\n"
        "      async arrayBuffer() {\n"
        "        return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);\n"
        "      },\n"
        "    };\n"
        "  }\n"
        "  async list(opts = {}) {\n"
        "    const prefix = opts.prefix || String();\n"
        "    const all = [];\n"
        "    walkKeys(OBJECTS_ROOT, [], all);\n"
        "    all.sort();\n"
        "    return {\n"
        "      objects: all.filter((k) => k.startsWith(prefix)).map((key) => ({ key })),\n"
        "      truncated: false,\n"
        "    };\n"
        "  }\n"
        "}\n"
        "const bucket = new R2Bucket();\n"
        "\n"
        "const env = {\n"
        "  TERRANE_BUCKET: bucket,\n"
        "  TERRANE_HOME_GATEWAY: 'https://home.terrane.test',\n"
        f"  TERRANE_ISSUERS: {json.dumps(issuer_pub_hex)},\n"
        f"  TERRANE_CATALOG_ID: {json.dumps(catalog_id)},\n"
        f"  TERRANE_SNAPSHOT_KEYS: {json.dumps(snapshot_pub_hex)},\n"
        f"  TERRANE_TS_KEYS: {json.dumps(ts_pub_hex)},\n"
        "  TERRANE_S3_ENDPOINT: 'https://127.0.0.1:18446',\n"
        "  TERRANE_S3_BUCKET: 'terrane-prod',\n"
        "  TERRANE_S3_REGION: 'auto',\n"
        "  TERRANE_S3_PATH_STYLE: 'true',\n"
        "  TERRANE_S3_ACCESS_KEY_ID: 'AKIAIOSFODNN7EXAMPLE',\n"
        "  TERRANE_S3_SECRET_ACCESS_KEY: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',\n"
        "};\n"
        "const ctx = { waitUntil() {}, passThroughOnException() {} };\n"
        "const worker = new Entrypoint(ctx, env);\n"
        "\n"
        "// 1. GET /v1/store -> 200 CBOR STORE record directly from index.wasm!\n"
        "const rStore = await worker.fetch(new Request('https://edge.terrane.test/v1/store'));\n"
        "assert.equal(rStore.status, 200);\n"
        "assert.equal(rStore.headers.get('content-type'), 'application/cbor');\n"
        "const storeBody = new Uint8Array(await rStore.arrayBuffer());\n"
        "assert.ok(storeBody.byteLength > 0);\n"
        "\n"
        "// 2. Unauthenticated catalog lookup -> 404 existence hiding.\n"
        "const rCat = await worker.fetch(new Request('https://edge.terrane.test/v1/public/catalog/refs/heads/main'));\n"
        "assert.equal(rCat.status, 404);\n"
        "\n"
        "// 3. Private domain route -> 404 + Cache-Control: private, no-store.\n"
        "const rPriv = await worker.fetch(new Request('https://edge.terrane.test/v1/private/team/catalog/refs/heads/release'));\n"
        "assert.equal(rPriv.status, 404);\n"
        "assert.equal(rPriv.headers.get('cache-control'), 'private, no-store');\n"
        "\n"
        "// 4. Mutating route on read-only edge -> 421 Misdirected Request with home gateway CBOR body.\n"
        "const rMut = await worker.fetch(new Request('https://edge.terrane.test/v1/public/packs', { method: 'POST' }));\n"
        "assert.equal(rMut.status, 421);\n"
        "assert.equal(rMut.headers.get('content-type'), 'application/cbor');\n"
        "const mutBody = Buffer.from(await rMut.arrayBuffer()).toString('latin1');\n"
        "assert.ok(mutBody.includes('https://home.terrane.test'), mutBody);\n"
        "\n"
        "// 5. Unauthenticated pack fetch -> 404 existence hiding (never leaks presigned URL).\n"
        "const rPackUnauth = await worker.fetch(new Request('https://edge.terrane.test/v1/public/packs/' + SAMPLE_PACK));\n"
        "assert.equal(rPackUnauth.status, 404);\n"
        "\n"
        "// 6. Expose a local HTTPS R2 server (18446) verifying SigV4 query parameters and serving STORE_DIR/objects,\n"
        "//    plus the live WASM Worker HTTPS frontend (18445), so `terrane checkout` executes end-to-end through index.wasm!\n"
        "let r2SigV4Hits = 0;\n"
        "let edgeRedirectHits = 0;\n"
        "const r2Server = https.createServer({ cert: TLS_CERT, key: TLS_KEY }, (req, res) => {\n"
        "  const u = new URL(req.url, 'https://127.0.0.1:18446');\n"
        "  assert.equal(u.searchParams.get('X-Amz-Algorithm'), 'AWS4-HMAC-SHA256');\n"
        "  assert.ok(u.searchParams.get('X-Amz-Signature'));\n"
        "  assert.equal(req.headers['authorization'], undefined);\n"
        "  assert.equal(req.headers['terrane-proof'], undefined);\n"
        "  const prefix = '/terrane-prod/';\n"
        "  if (!u.pathname.startsWith(prefix)) { res.writeHead(404); res.end(); return; }\n"
        "  const key = decodeURIComponent(u.pathname.slice(prefix.length));\n"
        "  const p = keyToFsPath(key);\n"
        "  if (!existsSync(p)) { res.writeHead(404); res.end(); return; }\n"
        "  const buf = readFileSync(p);\n"
        "  r2SigV4Hits += 1;\n"
        "  const range = req.headers['range'];\n"
        "  if (range && range.startsWith('bytes=')) {\n"
        "    const [sStr, eStr] = range.slice(6).split('-');\n"
        "    const start = Number(sStr);\n"
        "    const end = eStr ? Math.min(Number(eStr), buf.length - 1) : buf.length - 1;\n"
        "    const slice = buf.subarray(start, end + 1);\n"
        "    res.writeHead(206, {\n"
        "      'Content-Range': 'bytes ' + start + '-' + end + '/' + buf.length,\n"
        "      'Content-Length': String(slice.length),\n"
        "      'Content-Type': 'application/octet-stream',\n"
        "    });\n"
        "    res.end(slice);\n"
        "    return;\n"
        "  }\n"
        "  res.writeHead(200, { 'Content-Length': String(buf.length), 'Content-Type': 'application/octet-stream' });\n"
        "  res.end(buf);\n"
        "});\n"
        "\n"
        "const server = https.createServer({ cert: TLS_CERT, key: TLS_KEY }, async (req, res) => {\n"
        "  try {\n"
        "    const chunks = [];\n"
        "    for await (const c of req) chunks.push(c);\n"
        "    const body = Buffer.concat(chunks);\n"
        "    const hdrs = new Headers();\n"
        "    for (const [k, v] of Object.entries(req.headers)) {\n"
        "      if (typeof v === 'string') hdrs.set(k, v);\n"
        "      else if (Array.isArray(v)) hdrs.set(k, v.join(', '));\n"
        "    }\n"
        "    const init = { method: req.method, headers: hdrs };\n"
        "    if (req.method !== 'GET' && req.method !== 'HEAD' && body.length > 0) init.body = body;\n"
        "    const wResp = await worker.fetch(new Request('https://127.0.0.1:18445' + req.url, init));\n"
        "    if (wResp.status === 307) edgeRedirectHits += 1;\n"
        "    const outHdrs = {};\n"
        "    wResp.headers.forEach((val, key) => { outHdrs[key] = val; });\n"
        "    const outBuf = Buffer.from(await wResp.arrayBuffer());\n"
        "    res.writeHead(wResp.status, outHdrs);\n"
        "    res.end(outBuf);\n"
        "  } catch (err) {\n"
        "    res.writeHead(500);\n"
        "    res.end(String(err));\n"
        "  }\n"
        "});\n"
        "r2Server.listen(18446, '127.0.0.1', () => {\n"
        "  server.listen(18445, '127.0.0.1', () => {\n"
        "    console.log('TERRANE_EDGE_WASM_READY');\n"
        "  });\n"
        "});\n"
        "process.on('SIGTERM', () => {\n"
        "  console.log('TERRANE_EDGE_STATS:' + JSON.stringify({ r2SigV4Hits, edgeRedirectHits }));\n"
        "  process.exit(0);\n"
        "});\n"
    )

    edge_proc = subprocess.Popen(
        [NODE_BIN, "--import", str(edge_loader), str(edge_runner)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready_line = edge_proc.stdout.readline().strip()
        assert ready_line == "TERRANE_EDGE_WASM_READY", (
            f"terrane-edge Node/WASM worker failed to start: stdout={ready_line!r} stderr={edge_proc.stderr.read()!r}"
        )
        # Full end-to-end `terrane checkout` executed against compiled index.wasm + shim.mjs in Node/V8!
        # Seed ONLY pack IDs (zero local .pack files) so every .idx and ranged pack fetch hits index.wasm -> 307 SigV4 -> R2!
        edge_pack_cache = WORK / "edge-pack-cache"
        (edge_pack_cache / "public").mkdir(parents=True, exist_ok=True)
        known_ids = sorted({
            p.name[2:].split("-", 1)[0]
            for p in (STORE_DIR / "objects" / "d_public").rglob("f_*.pack.obj")
            if p.is_file()
        })
        (edge_pack_cache / "public" / "index.txt").write_text("\n".join(known_ids) + "\n")
        edge_checkout_dir = WORK / "edge-wasm-checkout"
        run_terrane(
            "checkout",
            "--store", "https://127.0.0.1:18445",
            "--token", str(admin_bundle),
            merged["commit"],
            str(edge_checkout_dir),
            extra_env={"TERRANE_PACK_CACHE": str(edge_pack_cache)},
        )
        assert (edge_checkout_dir / "a.txt").read_text() == "alpha-v2\n"
        assert (edge_checkout_dir / "c.txt").read_text() == "gamma\n"
        assert (edge_checkout_dir / "feature.txt").read_text() == "from-feature\n"
        assert (edge_checkout_dir / "main-only.txt").read_text() == "from-main\n"
    finally:
        edge_proc.terminate()
        try:
            edge_out, edge_err = edge_proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            edge_proc.kill()
            edge_out, edge_err = edge_proc.communicate()
    stats_line = next((ln for ln in edge_out.splitlines() if ln.startswith("TERRANE_EDGE_STATS:")), "")
    assert stats_line, f"missing TERRANE_EDGE_STATS: stdout={edge_out!r} stderr={edge_err!r}"
    edge_stats = json.loads(stats_line.split(":", 1)[1])
    assert edge_stats["r2SigV4Hits"] >= 1, edge_stats

    print("terrane end-to-end services VM qualification passed")
    PY
  '';
}
