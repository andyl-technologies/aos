##! End-to-end offline KVM VM test for live HTTP/2 gRPC REAPI v2 execution,
##! Bazel `RemoteAsset/FetchBlob`, `TerraneFetchBlobStore`, WAL provenance
##! promotion, cross-domain `terraned` REAPI CAS partitioning, and
##! `terrane-cached` lease extension + `terrane-gc`.
{
  lib,
  pkgs,
  mkSystem,
  testing,
}: let
  reapiHelperPy = ''
    import hashlib
    import socket
    import struct

    # RFC 7541 Appendix B Huffman codes for ASCII bytes 0..127.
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
                if i > 61 and (i - 62) < len(dyn_table):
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

    def grpc_unix_call(sock_path, path, proto_bytes, extra_headers=None):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(60.0)
        sock.connect(sock_path)
        try:
            sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            sock.sendall(h2_frame(0x04, 0x00, 0, struct.pack(">HI", 0x04, 16 * 1024 * 1024)))
            sock.sendall(h2_frame(0x08, 0x00, 0, struct.pack(">I", 16 * 1024 * 1024)))

            pb = path.encode("utf-8")
            hdr_block = (
                b"\x83\x86"
                + b"\x01\x09localhost"
                + b"\x04" + hpack_encode_int(len(pb), 7, 0) + pb
                + hpack_lit("content-type", "application/grpc")
                + hpack_lit("te", "trailers")
            )
            for k, v in (extra_headers or []):
                hdr_block += hpack_lit(k.lower(), v)
            sock.sendall(h2_frame(0x01, 0x04, 1, hdr_block))

            proto_list = proto_bytes if isinstance(proto_bytes, (list, tuple)) else [proto_bytes]
            body = bytearray()
            for msg in proto_list:
                body.extend(b"\x00" + struct.pack(">I", len(msg)) + msg)

            dyn = []
            initial_headers = None
            trailing_headers = None
            seen_data = False
            data = bytearray()
            conn_win = 65535
            stream_win = 65535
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

            # Drain initial server SETTINGS before streaming request body.
            process_one_frame()
            send_off = 0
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

            assert initial_headers is not None, "missing initial HTTP/2 HEADERS frame"
            if seen_data:
                assert "grpc-status" not in initial_headers, (
                    f"grpc-status illegally appeared in initial HEADERS on response with DATA: {initial_headers}"
                )
                assert trailing_headers is not None and "grpc-status" in trailing_headers, (
                    f"grpc-status missing from HTTP/2 trailing HEADERS after DATA: init={initial_headers} trail={trailing_headers}"
                )
                status = int(trailing_headers["grpc-status"])
                msg = trailing_headers.get("grpc-message", "")
            else:
                merged = dict(initial_headers)
                if trailing_headers:
                    merged.update(trailing_headers)
                status = int(merged.get("grpc-status", "0"))
                msg = merged.get("grpc-message", "")
            return status, msg, frames
        finally:
            sock.close()

    def assert_hpack_oversized_dyn_table_rejected(sock_path):
        """Send an HPACK dynamic table size update of 4097 (> 4096) and assert clean HTTP/2 rejection."""
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(15.0)
        sock.connect(sock_path)
        try:
            sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            sock.sendall(h2_frame(0x04, 0x00, 0, b""))
            pb = b"/build.bazel.remote.execution.v2.Capabilities/GetCapabilities"
            # RFC 7541 section 6.3: dynamic table size update 4097 (> default 4096) = 0x3f 0xe2 0x1f.
            bad_hdr_block = (
                b"\x3f\xe2\x1f"
                + b"\x83\x86"
                + b"\x01\x09localhost"
                + b"\x04" + hpack_encode_int(len(pb), 7, 0) + pb
                + hpack_lit("content-type", "application/grpc")
                + hpack_lit("te", "trailers")
            )
            sock.sendall(h2_frame(0x01, 0x05, 1, bad_hdr_block))

            rejected = False
            while True:
                try:
                    fh = recv_exact(sock, 9)
                except (EOFError, ConnectionResetError, BrokenPipeError):
                    rejected = True
                    break
                ln = (fh[0] << 16) | (fh[1] << 8) | fh[2]
                ftype = fh[3]
                flags = fh[4]
                sid = struct.unpack(">I", fh[5:9])[0] & 0x7fffffff
                payload = recv_exact(sock, ln) if ln else b""
                if ftype == 0x04 and not (flags & 0x01):
                    try:
                        sock.sendall(h2_frame(0x04, 0x01, 0, b""))
                    except (BrokenPipeError, ConnectionResetError):
                        rejected = True
                        break
                elif ftype == 0x07:
                    # GOAWAY frame: error code 0x09 = COMPRESSION_ERROR (RFC 7540).
                    err_code = struct.unpack(">I", payload[4:8])[0] if len(payload) >= 8 else 0
                    assert err_code in (0x01, 0x09), f"unexpected GOAWAY error code: {err_code:#x}"
                    rejected = True
                    break
                elif ftype == 0x03 and sid == 1:
                    rejected = True
                    break
                elif ftype == 0x01 and sid == 1:
                    raise AssertionError("server accepted HPACK dynamic table size update > 4096!")
            assert rejected, "expected HPACK dynamic table size update > 4096 to be rejected"
        finally:
            sock.close()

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

    def pb_digest(data):
        h = hashlib.sha256(data).hexdigest()
        return pb_field_str(1, h) + pb_field_varint(2, len(data)), h, len(data)
  '';

  leaseTestPy = ''
    import socket
    import struct

    def cbor_uint(major, n):
        m = major << 5
        if n < 24:
            return bytes([m | n])
        if n < 256:
            return bytes([m | 24, n])
        if n < 65536:
            return bytes([m | 25]) + struct.pack(">H", n)
        return bytes([m | 26]) + struct.pack(">I", n)

    def cbor_bytes(b):
        return cbor_uint(2, len(b)) + b

    def cbor_array(items):
        return cbor_uint(4, len(items)) + b"".join(items)

    def send_recv(sock, payload):
        sock.sendall(struct.pack(">I", len(payload)) + payload)
        hdr = b""
        while len(hdr) < 4:
            c = sock.recv(4 - len(hdr))
            assert c, "EOF"
            hdr += c
        n = struct.unpack(">I", hdr)[0]
        body = b""
        while len(body) < n:
            c = sock.recv(n - len(body))
            assert c, "EOF"
            body += c
        return body

    def decode_first_two_uints(cbor):
        assert (cbor[0] >> 5) == 4, f"expected array: {cbor.hex()}"
        idx = 1
        vals = []
        for _ in range(2):
            ai = cbor[idx] & 0x1f
            idx += 1
            if ai < 24:
                vals.append(ai)
            elif ai == 24:
                vals.append(cbor[idx])
                idx += 1
            elif ai == 25:
                vals.append(struct.unpack(">H", cbor[idx:idx + 2])[0])
                idx += 2
            elif ai == 26:
                vals.append(struct.unpack(">I", cbor[idx:idx + 4])[0])
                idx += 4
            elif ai == 27:
                vals.append(struct.unpack(">Q", cbor[idx:idx + 8])[0])
                idx += 8
        return vals[0], vals[1]

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect("/run/terrane/cache.sock")
    k1 = bytes([0x11] * 32)
    k2 = bytes([0x22] * 32)
    acq = cbor_array([cbor_uint(0, 1), cbor_array([cbor_bytes(k1)]), cbor_uint(0, 3600), cbor_uint(0, 424)])
    resp = send_recv(s, acq)
    disc, lease_id = decode_first_two_uints(resp)
    assert disc == 1 and lease_id > 0, f"AcquireLease failed: {resp.hex()}"

    ext = cbor_array([cbor_uint(0, 7), cbor_uint(0, lease_id), cbor_array([cbor_bytes(k1), cbor_bytes(k2)])])
    resp2 = send_recv(s, ext)
    disc2, ext_lease_id = decode_first_two_uints(resp2)
    assert disc2 == 8 and ext_lease_id == lease_id, f"ExtendLease failed: {resp2.hex()}"

    rel = cbor_array([cbor_uint(0, 2), cbor_uint(0, lease_id)])
    resp3 = send_recv(s, rel)
    assert (resp3[0] >> 5) == 4 and resp3[1] == 2, f"ReleaseLease failed: {resp3.hex()}"
    s.close()
    print("LEASE_EXTEND_OK")
  '';

  guestReapiTestPy = ''
    import hashlib
    import json
    import os
    import sys

    sys.path.insert(0, "/work")
    from reapi_helper import (
        grpc_unix_call, pb_digest, pb_field_bytes, pb_field_str, pb_field_varint, pb_parse
    )

    SOCK = "/run/host/reapi.sock"
    CFG = json.loads(open("/work/test_cfg.json").read())
    BASH_PKG = CFG["bash_pkg"]
    COREUTILS_PKG = CFG["coreutils_pkg"]
    BASH_NAR = CFG["bash_nar"]
    COREUTILS_NAR = CFG["coreutils_nar"]
    ASSET_PAYLOAD = CFG["asset_payload"].encode("utf-8")
    ASSET_SHA256 = CFG["asset_sha256"]
    ASSET_SRI = CFG["asset_sri"]

    def put_cas(blob):
        dig, h, sz = pb_digest(blob)
        entry = pb_field_bytes(1, dig) + pb_field_bytes(2, blob)
        req = pb_field_str(1, "public") + pb_field_bytes(2, entry) + pb_field_varint(5, 1)
        st, msg, _ = grpc_unix_call(SOCK, "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs", req)
        assert st == 0, f"BatchUpdateBlobs failed: {st} {msg}"
        return dig, h, sz

    def get_cas(h, sz):
        dig = pb_field_str(1, h) + pb_field_varint(2, sz)
        req = pb_field_str(1, "public") + pb_field_bytes(2, dig) + pb_field_varint(4, 1)
        st, msg, frames = grpc_unix_call(SOCK, "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs", req)
        assert st == 0, f"BatchReadBlobs failed: {st} {msg}"
        resp = pb_parse(frames[0])
        for fnum, _, val in resp:
            if fnum == 1:
                entry_fields = dict((k, v) for k, _, v in pb_parse(val))
                status_code = 0
                if 3 in entry_fields:
                    st_fields = dict((k, v) for k, _, v in pb_parse(entry_fields[3]))
                    status_code = st_fields.get(1, 0)
                return status_code, entry_fields.get(2, b"")
        return 5, b""

    # (a) GetCapabilities
    st, msg, frames = grpc_unix_call(SOCK, "/build.bazel.remote.execution.v2.Capabilities/GetCapabilities", b"")
    assert st == 0 and len(frames) == 1, f"GetCapabilities failed: {st} {msg}"

    # (b) CAS byte-exact canonical protobuf round-trip (broker -> terraned),
    #     > 4 MiB streaming ByteStream/Write + chunked ByteStream/Read (<= 2 MiB frames),
    #     and default-deny direct guest ActionCache/UpdateActionResult (H7).
    sample = b"reapi-cas-roundtrip-blob-42"
    _, sample_h, sample_sz = put_cas(sample)
    code, got = get_cas(sample_h, sample_sz)
    assert code == 0 and got == sample, f"CAS roundtrip mismatch: {code} {got!r}"

    big_blob = os.urandom(5 * 1024 * 1024 + 99)
    big_sha = hashlib.sha256(big_blob).hexdigest()
    big_sz = len(big_blob)
    bs_write_res = f"public/uploads/guest-bs-uuid-1/blobs/{big_sha}/{big_sz}"
    bs_write_frames = []
    chunk_sz = 1024 * 1024
    for off in range(0, big_sz, chunk_sz):
        part = big_blob[off:off + chunk_sz]
        finish = (off + len(part)) >= big_sz
        req = pb_field_str(1, bs_write_res)
        if off > 0:
            req += pb_field_varint(2, off)
        if finish:
            req += pb_field_varint(3, 1)
        req += pb_field_bytes(10, part)
        bs_write_frames.append(req)
    st, msg, w_frames = grpc_unix_call(SOCK, "/google.bytestream.ByteStream/Write", bs_write_frames)
    assert st == 0 and len(w_frames) == 1, f"guest ByteStream/Write failed: {st} {msg}"
    w_fields = dict((k, v) for k, _, v in pb_parse(w_frames[0]))
    assert w_fields.get(1) == big_sz, f"committed_size mismatch: {w_fields}"

    bs_read_req = pb_field_str(1, f"public/blobs/{big_sha}/{big_sz}")
    st, msg, r_frames = grpc_unix_call(SOCK, "/google.bytestream.ByteStream/Read", bs_read_req)
    assert st == 0 and len(r_frames) >= 3, f"expected >= 3 ReadResponse frames for 5 MiB blob, got st={st} len={len(r_frames)} msg={msg}"
    assembled = bytearray()
    for rf in r_frames:
        rf_fields = dict((k, v) for k, _, v in pb_parse(rf))
        chunk = rf_fields.get(10, b"")
        assert len(chunk) <= 2 * 1024 * 1024, f"ReadResponse chunk exceeded 2 MiB: {len(chunk)}"
        assembled.extend(chunk)
    assert len(assembled) == big_sz and hashlib.sha256(assembled).hexdigest() == big_sha, "guest ByteStream/Read SHA-256 mismatch"

    ac_dig = pb_field_str(1, hashlib.sha256(b"action-cache-test-key").hexdigest()) + pb_field_varint(2, 21)
    # Canonical proto3 omits default exit_code=0; tag 5 is stdout_raw.
    raw_ar = pb_field_bytes(5, b"cached-stdout-bytes")
    upd_req = pb_field_str(1, "public") + pb_field_bytes(2, ac_dig) + pb_field_bytes(3, raw_ar) + pb_field_varint(5, 1)
    st, msg, _ = grpc_unix_call(SOCK, "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult", upd_req)
    assert st == 7, f"expected PERMISSION_DENIED (7) for direct guest UpdateActionResult, got {st} {msg}"

    get_ar_req = pb_field_str(1, "public") + pb_field_bytes(2, ac_dig) + pb_field_varint(3, 1) + pb_field_varint(6, 1)
    st, msg, _ = grpc_unix_call(SOCK, "/build.bazel.remote.execution.v2.ActionCache/GetActionResult", get_ar_req)
    assert st == 5, f"expected NOT_FOUND (5) after denied guest UpdateActionResult, got {st} {msg}"

    # (c) Live Execution/Execute with valid real-narHash closure.json
    def run_execute(closure_entries, cmd_args, output_file="out.txt"):
        closure_bytes = json.dumps({"entries": closure_entries}).encode("utf-8")
        cl_dig, _, _ = put_cas(closure_bytes)
        file_node = pb_field_str(1, "closure.json") + pb_field_bytes(2, cl_dig) + pb_field_varint(4, 0)
        dir_bytes = pb_field_bytes(1, file_node)
        root_dig, _, _ = put_cas(dir_bytes)

        cmd_bytes = b"".join(pb_field_str(1, a) for a in cmd_args) + pb_field_str(7, output_file)
        cmd_dig, _, _ = put_cas(cmd_bytes)

        action_bytes = pb_field_bytes(1, cmd_dig) + pb_field_bytes(2, root_dig)
        action_dig, _, _ = put_cas(action_bytes)

        exec_req = pb_field_str(1, "public") + pb_field_varint(2, 1) + pb_field_bytes(6, action_dig) + pb_field_varint(8, 1)
        st, msg, frames = grpc_unix_call(SOCK, "/build.bazel.remote.execution.v2.Execution/Execute", exec_req)
        return st, msg, frames, action_dig

    valid_closure = [
        {"path": BASH_PKG, "narHash": BASH_NAR},
        {"path": COREUTILS_PKG, "narHash": COREUTILS_NAR},
    ]
    st, msg, frames, exec_action_dig = run_execute(
        valid_closure,
        [f"{BASH_PKG}/bin/bash", "-c", f"{COREUTILS_PKG}/bin/printf 'REAPI_EXEC_OK' > out.txt"],
    )
    assert st == 0 and len(frames) >= 1, f"valid Execution/Execute failed: {st} {msg}"

    op_fields = dict((k, v) for k, _, v in pb_parse(frames[-1]))
    assert op_fields.get(3, 0) == 1, f"Operation not done: {op_fields}"
    assert 4 not in op_fields, f"Operation returned error: {op_fields[4]}"
    any_fields = dict((k, v) for k, _, v in pb_parse(op_fields[5]))
    exec_resp_fields = dict((k, v) for k, _, v in pb_parse(any_fields[2]))
    ar_fields = pb_parse(exec_resp_fields[1])
    out_files = []
    exit_code = 0
    for k, _, v in ar_fields:
        if k == 4:
            exit_code = v
        elif k == 2:
            of = dict((fk, fv) for fk, _, fv in pb_parse(v))
            of_dig = dict((dk, dv) for dk, _, dv in pb_parse(of[2]))
            out_files.append((of[1].decode("utf-8"), of_dig[1].decode("utf-8"), of_dig.get(2, 0)))
    assert exit_code == 0, f"child worker exited with {exit_code}"
    assert len(out_files) == 1 and out_files[0][0] == "out.txt", f"unexpected output_files: {out_files}"
    code, harvested = get_cas(out_files[0][1], out_files[0][2])
    assert code == 0 and harvested == b"REAPI_EXEC_OK", f"harvested output mismatch: {code} {harvested!r}"

    # Verify ActionCache/GetActionResult hits the broker-verified ActionResult populated by Execution/Execute (H7).
    get_exec_ar_req = pb_field_str(1, "public") + pb_field_bytes(2, exec_action_dig) + pb_field_varint(3, 1) + pb_field_varint(6, 1)
    st, msg, ar_frames = grpc_unix_call(SOCK, "/build.bazel.remote.execution.v2.ActionCache/GetActionResult", get_exec_ar_req)
    assert st == 0 and len(ar_frames) == 1 and ar_frames[0] == exec_resp_fields[1], (
        f"broker-verified ActionCache hit mismatch: st={st} msg={msg!r}"
    )

    def assert_execute_rejected(closure_entries, label):
        st, msg, frames, _ = run_execute(closure_entries, [f"{BASH_PKG}/bin/bash", "-c", "true"])
        if st != 0:
            return
        assert len(frames) >= 1, f"{label}: expected Operation error frame"
        op_f = dict((k, v) for k, _, v in pb_parse(frames[-1]))
        assert 4 in op_f and 5 not in op_f, f"{label}: expected Operation.error, got {op_f}"
        err_st = dict((k, v) for k, _, v in pb_parse(op_f[4]))
        assert err_st.get(1, 0) == 9, f"{label}: expected FAILED_PRECONDITION (9), got {err_st}"

    # (d1) Forged narHash in closure.json MUST fail closed!
    forged_hash_closure = [{"path": BASH_PKG, "narHash": "sha256:" + ("f" * 64)}]
    assert_execute_rejected(forged_hash_closure, "forged narHash")

    # (d2) Out-of-scope store path in closure.json MUST fail closed!
    out_of_scope_closure = [{"path": "/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-secret-pkg", "narHash": BASH_NAR}]
    assert_execute_rejected(out_of_scope_closure, "out-of-scope path")

    # (e1) RemoteAsset/FetchBlob WITHOUT checksum.sri MUST fail closed!
    no_sri_req = pb_field_str(1, "public") + pb_field_str(4, "http://1.1.1.10:8080/bazel-asset.bin")
    st, msg, _ = grpc_unix_call(SOCK, "/build.bazel.remote.asset.v1.Fetch/FetchBlob", no_sri_req)
    assert st != 0, f"FetchBlob without checksum.sri must be rejected, got st={st}"

    # (e2) RemoteAsset/FetchBlob WITH valid checksum.sri fetches via aos-net-proxy -> Terrane CAS!
    qual = pb_field_str(1, "checksum.sri") + pb_field_str(2, ASSET_SRI)
    sri_req = (
        pb_field_str(1, "public")
        + pb_field_str(4, "http://1.1.1.10:8080/bazel-asset.bin")
        + pb_field_bytes(5, qual)
        + pb_field_varint(6, 1)
    )
    st, msg, frames = grpc_unix_call(SOCK, "/build.bazel.remote.asset.v1.Fetch/FetchBlob", sri_req)
    assert st == 0 and len(frames) == 1, f"valid FetchBlob failed: {st} {msg}"
    fb_fields = dict((k, v) for k, _, v in pb_parse(frames[0]))
    fb_dig = dict((k, v) for k, _, v in pb_parse(fb_fields[5]))
    assert fb_dig[1].decode("utf-8") == ASSET_SHA256, f"FetchBlob digest mismatch: {fb_dig}"
    assert fb_dig[2] == len(ASSET_PAYLOAD), f"FetchBlob size mismatch: {fb_dig}"
    code, fetched_blob = get_cas(ASSET_SHA256, len(ASSET_PAYLOAD))
    assert code == 0 and fetched_blob == ASSET_PAYLOAD, f"FetchBlob CAS read mismatch: {code} {fetched_blob!r}"

    print("GUEST_REAPI_ALL_OK")
  '';

  hostIsolationTestPy = ''
    import grp
    import hashlib
    import json
    import os
    import stat
    import sys

    sys.path.insert(0, "/tmp")
    from reapi_helper import (
        assert_hpack_oversized_dyn_table_rejected,
        grpc_unix_call, pb_digest, pb_field_bytes, pb_field_str, pb_field_varint, pb_parse
    )

    CFG = json.loads(open("/tmp/host_iso_cfg.json").read())
    TERRANED_SOCK = "/run/terraned/reapi/reapi.sock"
    BROKER_SOCK = CFG["broker_sock"]
    RUN_DIR = CFG["run_dir"]
    PROBE_OUT = CFG["probe_out"]
    ASSET_PAYLOAD = CFG["asset_payload"].encode("utf-8")
    ASSET_SHA256 = CFG["asset_sha256"]
    ACME_AUTH = [("authorization", "Bearer acme-reapi-bearer-secret")]

    def read_blob(sock, instance, h, sz, extra_headers=None):
        dig = pb_field_str(1, h) + pb_field_varint(2, sz)
        req = pb_field_str(1, instance) + pb_field_bytes(2, dig) + pb_field_varint(4, 1)
        st, msg, frames = grpc_unix_call(
            sock,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
            req,
            extra_headers=extra_headers,
        )
        assert st == 0, f"BatchReadBlobs failed on {sock} ({instance}): {st} {msg}"
        for k, _, v in pb_parse(frames[0]):
            if k == 1:
                ef = dict((ek, ev) for ek, _, ev in pb_parse(v))
                code = 0
                if 3 in ef:
                    code = dict((sk, sv) for sk, _, sv in pb_parse(ef[3])).get(1, 0)
                return code, ef.get(2, b"")
        return 5, b""

    def read_action_result(sock, instance, h, sz, extra_headers=None):
        dig = pb_field_str(1, h) + pb_field_varint(2, sz)
        req = pb_field_str(1, instance) + pb_field_bytes(2, dig) + pb_field_varint(3, 1) + pb_field_varint(6, 1)
        st, msg, frames = grpc_unix_call(
            sock,
            "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
            req,
            extra_headers=extra_headers,
        )
        return st, msg, frames[0] if frames else b""

    # (a) Verify hardened directory, socket modes, and non-overlapping `terrane-reapi` GID 426.
    run_dir_mode = stat.S_IMODE(os.stat(RUN_DIR).st_mode)
    assert run_dir_mode == 0o700, f"expected {RUN_DIR} mode 0700, got {oct(run_dir_mode)}"

    reapi_dir_mode = stat.S_IMODE(os.stat("/run/terraned/reapi").st_mode)
    assert (reapi_dir_mode & 0o777) == 0o750, f"expected /run/terraned/reapi perm 0750, got {oct(reapi_dir_mode)}"
    reapi_sock_mode = stat.S_IMODE(os.stat(TERRANED_SOCK).st_mode)
    assert reapi_sock_mode == 0o660, f"expected {TERRANED_SOCK} mode 0660, got {oct(reapi_sock_mode)}"
    assert grp.getgrnam("terrane-reapi").gr_gid == 426, "expected terrane-reapi GID 426"

    # (a2) HPACK dynamic table size update > 4096 MUST be rejected cleanly on Unix HTTP/2 REAPI socket!
    assert_hpack_oversized_dyn_table_rejected(TERRANED_SOCK)

    # (b) Verify `aos-net-proxy`'s `TerraneFetchBlobStore` populated L2 `terraned` CAS under "public",
    #     and test > 4 MiB streaming ByteStream/Write + chunked ByteStream/Read directly on terraned!
    code, got = read_blob(TERRANED_SOCK, "public", ASSET_SHA256, len(ASSET_PAYLOAD))
    assert code == 0 and got == ASSET_PAYLOAD, f"TerraneFetchBlobStore did not populate terraned L2 CAS: {code}"

    host_big = os.urandom(5 * 1024 * 1024 + 77)
    host_big_sha = hashlib.sha256(host_big).hexdigest()
    host_big_sz = len(host_big)
    bs_res = f"public/uploads/host-bs-uuid-1/blobs/{host_big_sha}/{host_big_sz}"
    bs_frames = []
    for off in range(0, host_big_sz, 1024 * 1024):
        part = host_big[off:off + 1024 * 1024]
        finish = (off + len(part)) >= host_big_sz
        req = pb_field_str(1, bs_res)
        if off > 0:
            req += pb_field_varint(2, off)
        if finish:
            req += pb_field_varint(3, 1)
        req += pb_field_bytes(10, part)
        bs_frames.append(req)
    st, msg, wf = grpc_unix_call(TERRANED_SOCK, "/google.bytestream.ByteStream/Write", bs_frames)
    assert st == 0 and len(wf) == 1, f"terraned ByteStream/Write failed: {st} {msg}"
    assert dict((k, v) for k, _, v in pb_parse(wf[0])).get(1) == host_big_sz

    st, msg, rf_list = grpc_unix_call(
        TERRANED_SOCK,
        "/google.bytestream.ByteStream/Read",
        pb_field_str(1, f"public/blobs/{host_big_sha}/{host_big_sz}"),
    )
    assert st == 0 and len(rf_list) >= 3, f"terraned ByteStream/Read expected >= 3 frames, got st={st} len={len(rf_list)} msg={msg}"
    host_assembled = bytearray()
    for rf in rf_list:
        chunk = dict((k, v) for k, _, v in pb_parse(rf)).get(10, b"")
        assert len(chunk) <= 2 * 1024 * 1024, f"ReadResponse chunk exceeded 2 MiB: {len(chunk)}"
        host_assembled.extend(chunk)
    assert len(host_assembled) == host_big_sz and hashlib.sha256(host_assembled).hexdigest() == host_big_sha

    # (c) Verify kernel SO_PEERCRED peer refusal AND cross-tenant refusal on unauthorized `private/*` domains!
    #     1) Connect as sandbox-range UID 1048576 (>= SANDBOX_UID_BASE_MIN) with GID 426 (`terrane-reapi`):
    #        POSIX mode 0660 permits connect(2), proving `terraned`'s SO_PEERCRED check itself immediately
    #        drops unauthorized peers!
    peercred_probe = (
        "import socket; "
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); "
        "s.settimeout(5.0); "
        f"s.connect({TERRANED_SOCK!r}); "
        "closed = False\n"
        "try:\n"
        "  s.sendall(b'PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n')\n"
        "  data = s.recv(64)\n"
        "  closed = (len(data) == 0)\n"
        "except (BrokenPipeError, ConnectionResetError):\n"
        "  closed = True\n"
        "assert closed, 'expected SO_PEERCRED immediate close for sandbox UID 1048576'"
    )
    import subprocess as _sp
    probe_res = _sp.run(
        ["${pkgs.python3}/bin/python3", "-c", peercred_probe],
        user=1048576,
        group=426,
        capture_output=True,
        text=True,
    )
    assert probe_res.returncode == 0, f"SO_PEERCRED refusal probe failed: {probe_res.stdout} {probe_res.stderr}"

    #     2) Even for an allowed local peer (UID 0), unauthenticated requests targeting `private/acme`
    #        or `private/unauth` MUST fail closed with existence-hiding GRPC_NOT_FOUND (5)!
    secret = b"acme-top-secret-private-cas-blob"
    s_dig, s_h, s_sz = pb_digest(secret)
    entry = pb_field_bytes(1, s_dig) + pb_field_bytes(2, secret)
    for priv_dom in ("private/acme", "private/unauth"):
        unauth_put = pb_field_str(1, priv_dom) + pb_field_bytes(2, entry) + pb_field_varint(5, 1)
        st_unauth, msg_unauth, _ = grpc_unix_call(
            TERRANED_SOCK,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
            unauth_put,
        )
        assert st_unauth == 5, f"expected private domain refusal (NOT_FOUND=5) on {priv_dom}, got {st_unauth} {msg_unauth}"
        unauth_read = pb_field_str(1, priv_dom) + pb_field_bytes(2, s_dig) + pb_field_varint(4, 1)
        st_unauth_r, msg_unauth_r, _ = grpc_unix_call(
            TERRANED_SOCK,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
            unauth_read,
        )
        assert st_unauth_r == 5, f"expected private domain read refusal (NOT_FOUND=5) on {priv_dom}, got {st_unauth_r} {msg_unauth_r}"

    # Authenticated private/acme write succeeds and stays strictly isolated from public.
    put_req = pb_field_str(1, "private/acme") + pb_field_bytes(2, entry) + pb_field_varint(5, 1)
    st, msg, _ = grpc_unix_call(
        TERRANED_SOCK,
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
        put_req,
        extra_headers=ACME_AUTH,
    )
    assert st == 0, f"authenticated private/acme BatchUpdateBlobs failed: {st} {msg}"

    # Private domain can read it with auth, while "public" MUST NOT see it, and
    # unauthenticated SO_PEERCRED targeting "private/acme" is STILL refused!
    code, got = read_blob(TERRANED_SOCK, "private/acme", s_h, s_sz, extra_headers=ACME_AUTH)
    assert code == 0 and got == secret, f"private/acme read failed: {code}"

    code_pub_direct, _ = read_blob(TERRANED_SOCK, "public", s_h, s_sz)
    assert code_pub_direct == 5, f"private blob leaked to public on terraned: code={code_pub_direct}"

    # Store an ActionResult carrying output_symlinks (tag 12) + execution_metadata (tag 9) + stdout_raw (tag 5).
    ac_key = b"acme-private-action-restart-key"
    ac_h = hashlib.sha256(ac_key).hexdigest()
    ac_sz = len(ac_key)
    ac_dig = pb_field_str(1, ac_h) + pb_field_varint(2, ac_sz)
    out_sym = pb_field_str(1, "bin/acme-tool") + pb_field_str(2, "../libexec/acme-tool")
    exec_meta = pb_field_str(1, "reapi-acme-worker-1")
    ac_raw = pb_field_bytes(5, b"acme-private-action-stdout") + pb_field_bytes(9, exec_meta) + pb_field_bytes(12, out_sym)
    ac_put_req = pb_field_str(1, "private/acme") + pb_field_bytes(2, ac_dig) + pb_field_bytes(3, ac_raw) + pb_field_varint(5, 1)
    st, msg, _ = grpc_unix_call(
        TERRANED_SOCK,
        "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
        ac_put_req,
        extra_headers=ACME_AUTH,
    )
    assert st == 0, f"private UpdateActionResult failed: {st} {msg}"

    st, msg, got_ar = read_action_result(TERRANED_SOCK, "private/acme", ac_h, ac_sz, extra_headers=ACME_AUTH)
    assert st == 0 and got_ar == ac_raw, f"private/acme GetActionResult failed: {st} {msg} {got_ar!r}"
    ar_parsed = pb_parse(got_ar)
    syms = [dict((sk, sv) for sk, _, sv in pb_parse(v)) for k, _, v in ar_parsed if k == 12]
    metas = [dict((mk, mv) for mk, _, mv in pb_parse(v)) for k, _, v in ar_parsed if k == 9]
    assert len(syms) == 1 and syms[0][1] == b"bin/acme-tool" and syms[0][2] == b"../libexec/acme-tool", syms
    assert len(metas) == 1 and metas[0][1] == b"reapi-acme-worker-1", metas

    st_pub_ac, _, _ = read_action_result(TERRANED_SOCK, "public", ac_h, ac_sz)
    assert st_pub_ac == 5, f"private ActionResult leaked to public on terraned: st={st_pub_ac}"

    # (d) Host UID 0 MUST be rejected when connecting to the sandbox's BROKER_SOCK (C5).
    host_rejected = False
    try:
        st_host, _, _ = grpc_unix_call(
            BROKER_SOCK,
            "/build.bazel.remote.execution.v2.Capabilities/GetCapabilities",
            b"",
        )
        if st_host != 0:
            host_rejected = True
    except (EOFError, BrokenPipeError, ConnectionResetError, OSError, RuntimeError):
        host_rejected = True
    assert host_rejected, f"host UID 0 must be rejected on per-sandbox {BROKER_SOCK}"

    # Export private digests so cross-domain and post-restart probes can verify them.
    with open(PROBE_OUT, "w", encoding="utf-8") as f:
        json.dump(
            {
                "hash": s_h,
                "size": s_sz,
                "ac_hash": ac_h,
                "ac_size": ac_sz,
            },
            f,
        )
    os.chmod(PROBE_OUT, 0o644)

    print("HOST_DOMAIN_ISOLATION_OK")
  '';

  hostRestartPersistencePy = ''
    import json
    import sys

    sys.path.insert(0, "/tmp")
    from reapi_helper import (
        grpc_unix_call, pb_field_bytes, pb_field_str, pb_field_varint, pb_parse
    )

    CFG = json.loads(open("/tmp/host_iso_cfg.json").read())
    PROBE = json.loads(open(CFG["probe_out"]).read())
    TERRANED_SOCK = "/run/terraned/reapi/reapi.sock"
    ASSET_PAYLOAD = CFG["asset_payload"].encode("utf-8")
    ASSET_SHA256 = CFG["asset_sha256"]
    EXPECTED_SECRET = b"acme-top-secret-private-cas-blob"
    OUT_SYM = pb_field_str(1, "bin/acme-tool") + pb_field_str(2, "../libexec/acme-tool")
    EXEC_META = pb_field_str(1, "reapi-acme-worker-1")
    EXPECTED_AC_RAW = pb_field_bytes(5, b"acme-private-action-stdout") + pb_field_bytes(9, EXEC_META) + pb_field_bytes(12, OUT_SYM)
    ACME_AUTH = [("authorization", "Bearer acme-reapi-bearer-secret")]

    def read_blob(instance, h, sz, extra_headers=None):
        dig = pb_field_str(1, h) + pb_field_varint(2, sz)
        req = pb_field_str(1, instance) + pb_field_bytes(2, dig) + pb_field_varint(4, 1)
        st, msg, frames = grpc_unix_call(
            TERRANED_SOCK,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
            req,
            extra_headers=extra_headers,
        )
        assert st == 0, f"post-restart BatchReadBlobs failed ({instance}): {st} {msg}"
        for k, _, v in pb_parse(frames[0]):
            if k == 1:
                ef = dict((ek, ev) for ek, _, ev in pb_parse(v))
                code = 0
                if 3 in ef:
                    code = dict((sk, sv) for sk, _, sv in pb_parse(ef[3])).get(1, 0)
                return code, ef.get(2, b"")
        return 5, b""

    def read_action_result(instance, h, sz, extra_headers=None):
        dig = pb_field_str(1, h) + pb_field_varint(2, sz)
        req = pb_field_str(1, instance) + pb_field_bytes(2, dig) + pb_field_varint(3, 1) + pb_field_varint(6, 1)
        st, msg, frames = grpc_unix_call(
            TERRANED_SOCK,
            "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
            req,
            extra_headers=extra_headers,
        )
        return st, msg, frames[0] if frames else b""

    # Private CAS blob survives `systemctl restart terraned.service` and stays isolated from "public".
    code, got = read_blob("private/acme", PROBE["hash"], PROBE["size"], extra_headers=ACME_AUTH)
    assert code == 0 and got == EXPECTED_SECRET, (
        f"private/acme CAS blob did not survive terraned restart: code={code} got={got!r}"
    )
    code_pub, _ = read_blob("public", PROBE["hash"], PROBE["size"])
    assert code_pub == 5, f"private/acme CAS blob leaked to public after restart: code={code_pub}"

    # Private ActionCache entry (with output_symlinks + execution_metadata) survives restart & stays isolated.
    st, msg, got_ar = read_action_result("private/acme", PROBE["ac_hash"], PROBE["ac_size"], extra_headers=ACME_AUTH)
    assert st == 0 and got_ar == EXPECTED_AC_RAW, (
        f"private/acme ActionResult did not survive terraned restart: st={st} msg={msg!r} got={got_ar!r}"
    )
    st_pub, _, _ = read_action_result("public", PROBE["ac_hash"], PROBE["ac_size"])
    assert st_pub == 5, f"private/acme ActionResult leaked to public after restart: st={st_pub}"

    # Unauthenticated request targeting private/acme STILL fails closed (NOT_FOUND=5) after restart!
    st_unauth, _, _ = read_action_result("private/acme", PROBE["ac_hash"], PROBE["ac_size"])
    assert st_unauth == 5, f"expected post-restart private/acme refusal (NOT_FOUND=5), got {st_unauth}"

    # Public CAS blob also survives `systemctl restart terraned.service`.
    code_asset, got_asset = read_blob("public", ASSET_SHA256, len(ASSET_PAYLOAD))
    assert code_asset == 0 and got_asset == ASSET_PAYLOAD, (
        f"public CAS blob did not survive terraned restart: code={code_asset}"
    )

    print("HOST_TERRANED_RESTART_PERSISTENCE_OK")
  '';

  guestCrossDomainProbePy = ''
    import json
    import sys

    sys.path.insert(0, "/work")
    from reapi_helper import (
        grpc_unix_call, pb_field_bytes, pb_field_str, pb_field_varint, pb_parse
    )

    PROBE = json.loads(open("/work/private_probe.json").read())
    SOCK = "/run/host/reapi.sock"
    dig = pb_field_str(1, PROBE["hash"]) + pb_field_varint(2, PROBE["size"])
    req = pb_field_str(1, "private/acme") + pb_field_bytes(2, dig) + pb_field_varint(4, 1)
    st, msg, frames = grpc_unix_call(SOCK, "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs", req)
    assert st == 0, f"BatchReadBlobs failed on guest broker socket: {st} {msg}"
    code = 5
    for k, _, v in pb_parse(frames[0]):
        if k == 1:
            ef = dict((ek, ev) for ek, _, ev in pb_parse(v))
            code = 0
            if 3 in ef:
                code = dict((sk, sv) for sk, _, sv in pb_parse(ef[3])).get(1, 0)
    assert code == 5, f"public broker allowed reading private/acme blob: code={code}"
    print("GUEST_CROSS_DOMAIN_ISOLATION_OK")
  '';

  sandboxSystem = mkSystem {
    modules = [
      ../../systems/_server-vm.nix
      {
        aos.terrane = {
          enable = true;
          issuers = [
            # Ed25519 public key for deterministic test seed bytes 01..20.
            "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
          ];
          gateway = {
            enable = true;
            reapiUnixSocket = "/run/terraned/reapi/reapi.sock";
            reapiUnixMode = "0660";
            reapiUnixGroup = "terrane-reapi";
            reapiUnixAllowedUids = [0 962];
            surfaceBearerTokens = "/etc/terrane/reapi-bearers.json";
            reapiDomainTokens = {
              "private/acme" = "/etc/terrane/reapi-acme.token";
            };
          };
          exposures = [
            {
              surface = "reapi";
              view = "heads/reapi";
              domain = "public";
              endpoint = "/reapi";
              reader = "following";
              writer = "manual";
              tokenFile = "/etc/terrane/reapi.token";
            }
          ];
          cache = {
            enable = true;
            directory = "/var/cache/terrane/cache";
            limit = 134217728;
          };
        };

        aos.sandbox = {
          enable = true;
          capacity = 32;
          maxPerUser = 16;
          internet = true;
          destinations = ["1.1.1.0/24"];
          dnsUseHostResolv = false;
          dnsmasqExtraArgs = [
            "--address=/asset.test/1.1.1.10"
          ];
          terrane.domains = ["public" "private/acme"];
          buildBroker = {
            enable = true;
            reapiSocketPath = "/run/terraned/reapi/reapi.sock";
            retireHostNixDaemon = true;
          };
          netProxy = {
            enable = true;
            mode = "attenuated-network";
            listenPort = 3128;
            connectAllowed = true;
            requireSniMatch = true;
            allowHttp = true;
            allowFodNetwork = true;
            terraneReapiSocket = "/run/terraned/reapi/reapi.sock";
          };
        };

        environment.etc = {
          "aos-reapi-test/reapi_helper.py".text = reapiHelperPy;
          "aos-reapi-test/guest_reapi_test.py".text = guestReapiTestPy;
          "aos-reapi-test/guest_cross_domain_probe.py".text = guestCrossDomainProbePy;
          "aos-reapi-test/host_isolation_test.py".text = hostIsolationTestPy;
          "aos-reapi-test/host_restart_persistence.py".text = hostRestartPersistencePy;
          "aos-reapi-test/lease_test.py".text = leaseTestPy;
        };

        environment.systemPackages = [
          pkgs.bash
          pkgs.coreutils
          pkgs.curl
          pkgs.e2fsprogs
          pkgs.iproute2
          pkgs.nftables
          pkgs.nix
          pkgs.python3
          pkgs.terrane
        ];
      }
    ];
    systemName = "server-sandbox-reapi-terrane";
  };

  sandboxBase = "${pkgs.aos-sandbox-base}";
  bashPkg = "${pkgs.bash}";
  coreutilsPkg = "${pkgs.coreutils}";
  nixPkg = "${pkgs.nix}";
  pythonPkg = "${pkgs.python3}";
in
  testing.mkVMTest {
    name = "sandbox-reapi-terrane";
    system = sandboxSystem;
    memory = 2048;
    timeout = 540;
    kernelParams = ["earlycon=uart,io,0x3f8"];
    extraDisks = [
      {sizeMiB = 1024;}
      {sizeMiB = 256;}
    ];
    testScript = ''
      import base64
      import hashlib
      import json
      import shlex
      import textwrap

      SANDBOX_BASE = ${builtins.toJSON sandboxBase}
      BASH_PKG = ${builtins.toJSON bashPkg}
      COREUTILS_PKG = ${builtins.toJSON coreutilsPkg}
      NIX_PKG = ${builtins.toJSON nixPkg}
      PYTHON_PKG = ${builtins.toJSON pythonPkg}
      REAPI_HELPER_PY = "/etc/aos-reapi-test/reapi_helper.py"
      GUEST_REAPI_TEST_PY = "/etc/aos-reapi-test/guest_reapi_test.py"
      GUEST_CROSS_DOMAIN_PROBE_PY = "/etc/aos-reapi-test/guest_cross_domain_probe.py"
      HOST_ISOLATION_TEST_PY = "/etc/aos-reapi-test/host_isolation_test.py"
      HOST_RESTART_PERSISTENCE_PY = "/etc/aos-reapi-test/host_restart_persistence.py"
      LEASE_TEST_PY = "/etc/aos-reapi-test/lease_test.py"

      USERS = {
          "alice": (1000, 100, "100,960", "/var/home/alice"),
      }

      def _as_cmd(user, cmd):
          uid, gid, groups, home = USERS[user]
          return (
              f"env HOME={shlex.quote(home)} USER={shlex.quote(user)} "
              f"setpriv --reuid={uid} --regid={gid} --groups={groups} "
              f"/bin/sh -c {shlex.quote(cmd)}"
          )

      def run_as(user, cmd, timeout=90):
          return vm.succeed(_as_cmd(user, cmd), timeout=timeout)

      # 1. Provision Alice, XFS /var/lib/aos-sandbox, ext4+verity /var/cache/terrane,
      #    initialize Terrane FsStore, and start the complete daemon stack.
      vm.succeed(textwrap.dedent("""
          set -eu
          mkdir -p /var/home/alice
          grep -q '^alice:' /etc/passwd || echo 'alice:x:1000:100:Alice:/var/home/alice:/bin/sh' >> /etc/passwd
          grep -q '^alice:' /etc/shadow || echo 'alice:!*::0:9999:7:::' >> /etc/shadow
          sed -i 's/^aos-sandbox-users:x:\\([0-9]*\\):.*/aos-sandbox-users:x:\\1:alice/' /etc/group
          chown -R 1000:100 /var/home/alice

          printf '1.1.1.10 asset.test\n' >> /etc/hosts

          systemctl stop aos-sandboxd.service aos-net-proxy.service terrane-cached.service terrane-seal.service terrane-cache-setup.service terraned.service || true

          modprobe xfs || true
          mkfs.xfs -f -m reflink=1,crc=1 /dev/vdb
          mkdir -p /var/lib/aos-sandbox
          mount -t xfs -o prjquota /dev/vdb /var/lib/aos-sandbox
          chmod 0711 /var/lib/aos-sandbox

          mkfs.ext4 -q -F -b 4096 -O verity,project,quota /dev/vdc
          mkdir -p /var/lib/terrane/store /var/cache/terrane /run/terrane /etc/terrane
          mount -t ext4 -o prjquota /dev/vdc /var/cache/terrane
          mkdir -p /var/cache/terrane/cache
          systemd-sysusers /etc/sysusers.d/terrane.conf
          systemd-tmpfiles --create /etc/tmpfiles.d/terrane.conf
          python3 -c 'open("/etc/terrane/issuer.key", "wb").write(bytes(range(1, 33)))'
          chmod 0600 /etc/terrane/issuer.key
          NOW_TS="$(date +%s)"
          EXP_TS="$((NOW_TS + 7200))"
          terrane token issue \
            --domain public \
            --subject reapi-gw \
            --grant "**=read,fork,commit,tag,admin" \
            --grant "wal/reapi-gw=commit" \
            --claim "writer_id=reapi-gw" \
            --expires "$EXP_TS" \
            --key /etc/terrane/issuer.key \
            --output /etc/terrane/reapi.token \
            --json >/dev/null
          terrane token issue \
            --domain acme \
            --subject reapi-acme \
            --grant "**=read,fork,commit,tag,admin" \
            --grant "wal/reapi-acme=commit" \
            --claim "writer_id=reapi-acme" \
            --expires "$EXP_TS" \
            --key /etc/terrane/issuer.key \
            --output /etc/terrane/reapi-acme.token \
            --json >/dev/null
          chown terraned:terraned /etc/terrane/reapi.token /etc/terrane/reapi-acme.token
          chmod 0600 /etc/terrane/reapi.token /etc/terrane/reapi-acme.token
          python3 -c 'import json; open("/etc/terrane/reapi-bearers.json", "w").write(json.dumps([{"token": "acme-reapi-bearer-secret", "subject": "acme-reapi-client", "domain": "private/acme", "surfaces": ["reapi"], "read": True, "commit": True}]))'
          chown terraned:terraned /etc/terrane/reapi-bearers.json
          chmod 0600 /etc/terrane/reapi-bearers.json

          if [ ! -f /var/lib/terrane/store/objects/f_STORE.obj ]; then
            terrane init --store file:///var/lib/terrane/store --json
          fi
          chown -R terraned:terraned /var/lib/terrane/store
          chmod -R g+rwX /var/lib/terrane/store

          systemctl reset-failed terrane-cache-setup.service terrane-seal.service terrane-cached.service terraned.service aos-net-proxy.service aos-sandboxd.service || true
          systemctl start terrane-cache-setup.service
          systemctl start terrane-seal.service
          for _ in $(seq 1 50); do
            test -S /run/terrane/seal.sock && break
            sleep 0.1
          done
          systemctl start terrane-cached.service
          systemctl start terraned.service
          for _ in $(seq 1 50); do
            test -S /run/terraned/reapi/reapi.sock && break
            sleep 0.1
          done
          systemctl start aos-sbx-gateway.service
          systemctl start aos-sbx-dns.service
          systemctl start aos-net-proxy.service
          systemctl start aos-sandboxd.socket
          systemctl start aos-sandboxd.service
      """).strip())

      vm.wait_until_succeeds("systemctl is-active --quiet terraned.service")
      vm.wait_until_succeeds("systemctl is-active --quiet terrane-cached.service")
      vm.wait_until_succeeds("systemctl is-active --quiet aos-net-proxy.service")
      vm.wait_until_succeeds("systemctl is-active --quiet aos-sandboxd.service")
      vm.fail("systemctl is-active --quiet nix-daemon.service")
      vm.succeed("test -S /run/terraned/reapi/reapi.sock")
      vm.succeed("test -S /run/aos-net-proxy/fetch.sock")

      # 2. Set up offline routed `ext-peer` netns (`1.1.1.10:8080`) serving a test Bazel asset.
      asset_payload = "aos-reapi-remote-asset-verified-tarball-v1\n"
      asset_bytes = asset_payload.encode("utf-8")
      asset_sha256 = hashlib.sha256(asset_bytes).hexdigest()
      asset_sri = "sha256-" + base64.b64encode(hashlib.sha256(asset_bytes).digest()).decode("ascii")

      vm.succeed(textwrap.dedent(f"""
          set -eu
          ip netns add ext-peer
          ip link add veth-ext-h type veth peer name veth-ext-p
          ip link set veth-ext-p netns ext-peer
          ip addr add 10.250.0.1/24 dev veth-ext-h
          ip link set veth-ext-h up
          ip -n ext-peer addr add 10.250.0.2/24 dev veth-ext-p
          ip -n ext-peer addr add 1.1.1.10/32 dev lo
          ip -n ext-peer link set lo up
          ip -n ext-peer link set veth-ext-p up
          ip -n ext-peer route add default via 10.250.0.1
          ip route replace 1.1.1.10/32 via 10.250.0.2 dev veth-ext-h

          mkdir -p /tmp/ext-http
          printf %s {shlex.quote(asset_payload)} > /tmp/ext-http/bazel-asset.bin
          ip netns exec ext-peer python3 -m http.server 8080 --bind 1.1.1.10 --directory /tmp/ext-http >/tmp/ext-http.log 2>&1 &
          for _ in $(seq 1 50); do
            if curl -sf http://1.1.1.10:8080/bazel-asset.bin >/dev/null; then
              break
            fi
            sleep 0.1
          done
      """).strip())

      # 3. Create & start `reapi-pub` build-broker sandbox with online policy and roots.
      reapi_pub_spec = {
          "base": SANDBOX_BASE,
          "initMode": "ephemeral",
          "roots": [BASH_PKG, COREUTILS_PKG, NIX_PKG, PYTHON_PKG],
          "limits": {
              "memory": 536870912,
              "cpu": 200,
              "tasks": 256,
              "disk": 268435456,
          },
          "network": {
              "dns": True,
              "allow": [{"to": "internet"}],
              "publish": [],
          },
          "nesting": {
              "maxDepth": 0,
              "maxChildren": 0,
              "diskPool": 0,
              "buildBroker": True,
          },
      }
      vm.succeed(
          "cat > /tmp/reapi-pub.json << 'JSON'\n"
          + json.dumps(reapi_pub_spec)
          + "\nJSON\nchmod 0644 /tmp/reapi-pub.json"
      )
      created = json.loads(run_as("alice", "aos-sandbox create reapi-pub --spec /tmp/reapi-pub.json --json"))
      reapi_pub_id = created["sandbox"]
      run_as("alice", "aos-sandbox start reapi-pub", timeout=60)

      # Verify broker-closure.json carries real non-zero SHA-256 NAR hashes!
      closure_json = json.loads(vm.succeed(f"cat /run/aos-sandbox/{reapi_pub_id}/broker-closure.json"))
      entries = {e["path"]: e["narHash"] for e in closure_json["entries"]}
      assert BASH_PKG in entries, f"bash missing from closure manifest: {list(entries)[:5]}"
      assert COREUTILS_PKG in entries, "coreutils missing from closure manifest"
      assert not any(h.endswith("0" * 64) for h in entries.values()), "found zero narHash in broker-closure.json!"
      bash_nar = entries[BASH_PKG]
      coreutils_nar = entries[COREUTILS_PKG]

      # Verify both `/run/host/build.sock` and `/run/host/reapi.sock` are mounted inside the sandbox.
      run_as("alice", f"aos-sandbox exec reapi-pub -- {COREUTILS_PKG}/bin/test -S /run/host/build.sock")
      run_as("alice", f"aos-sandbox exec reapi-pub -- {COREUTILS_PKG}/bin/test -S /run/host/reapi.sock")

      # Stage helper + test scripts + JSON config inside `/work` and `/tmp`.
      work_dir = f"/var/lib/aos-sandbox/sandboxes/{reapi_pub_id}/work"
      guest_cfg = json.dumps({
          "bash_pkg": BASH_PKG,
          "coreutils_pkg": COREUTILS_PKG,
          "bash_nar": bash_nar,
          "coreutils_nar": coreutils_nar,
          "asset_payload": asset_payload,
          "asset_sha256": asset_sha256,
          "asset_sri": asset_sri,
      })
      vm.succeed(
          f"cp {shlex.quote(REAPI_HELPER_PY)} /tmp/reapi_helper.py && "
          f"cp {shlex.quote(REAPI_HELPER_PY)} {shlex.quote(work_dir)}/reapi_helper.py && "
          f"cp {shlex.quote(GUEST_REAPI_TEST_PY)} {shlex.quote(work_dir)}/test_reapi.py && "
          f"printf %s {shlex.quote(guest_cfg)} > {shlex.quote(work_dir)}/test_cfg.json && "
          f"chmod 0644 /tmp/reapi_helper.py {shlex.quote(work_dir)}/reapi_helper.py "
          f"{shlex.quote(work_dir)}/test_reapi.py {shlex.quote(work_dir)}/test_cfg.json"
      )

      # 4. Run live HTTP/2 gRPC REAPI v2 + RemoteAsset tests from inside `reapi-pub`.
      out = run_as(
          "alice",
          f"aos-sandbox exec reapi-pub -- {shlex.quote(PYTHON_PKG + '/bin/python3')} /work/test_reapi.py",
          timeout=120,
      )
      assert "GUEST_REAPI_ALL_OK" in out, out

      # 5. Verify live Nix build via `/run/host/build.sock` emits canonical signed `ns = "nix"`
      #    WAL segments and `TRNPACK` delta packs under `/var/lib/aos-sandbox/.wal`.
      nix_build_out = run_as("alice", (
          f"aos-sandbox exec reapi-pub -- {shlex.quote(NIX_PKG + '/bin/nix-build')} --no-out-link -E "
          + shlex.quote(
              f'derivation {{ name = "wal-test-pkg"; system = "x86_64-linux"; '
              f'builder = "{BASH_PKG}/bin/bash"; '
              f'args = ["-c" "echo wal-ok > $out"]; }}'
          )
      ), timeout=120).strip()
      assert nix_build_out.startswith("/nix/store/"), f"unexpected nix-build output: {nix_build_out!r}"
      vm.succeed('test -f /var/lib/aos-sandbox/.wal/objects/f_STORE.obj')
      vm.succeed('test "$(stat -c %a /var/lib/aos-sandbox/.wal/.broker-signer.key)" = "600"')
      vm.succeed('test -f /var/lib/aos-sandbox/.wal/objects/d_public/d_wal/d_aos-build-broker/f_00000000000000000001.wal.obj')
      vm.succeed('test -n "$(ls /var/lib/aos-sandbox/.wal/objects/d_public/d_wal/d_aos-build-broker/d_packs/d_*/f_*.pack.obj 2>/dev/null)"')
      vm.succeed('test -n "$(ls /var/lib/aos-sandbox/.wal/objects/d_public/d_wal/d_aos-build-broker/d_packs/d_*/f_*.idx.obj 2>/dev/null)"')

      # 6. Verify `TerraneFetchBlobStore` L2 CAS population, hardened permissions/peer auth (C5 + C6),
      #    and cross-domain isolation on both `terraned` and `reapi-pub`'s broker socket.
      host_iso_cfg = json.dumps({
          "broker_sock": f"/run/aos-sandbox/{reapi_pub_id}/reapi.sock",
          "run_dir": f"/run/aos-sandbox/{reapi_pub_id}",
          "probe_out": f"{work_dir}/private_probe.json",
          "asset_payload": asset_payload,
          "asset_sha256": asset_sha256,
      })
      vm.succeed(
          f"printf %s {shlex.quote(host_iso_cfg)} > /tmp/host_iso_cfg.json && "
          f"cp {shlex.quote(GUEST_CROSS_DOMAIN_PROBE_PY)} {shlex.quote(work_dir)}/probe_cross_domain.py && "
          f"chmod 0644 {shlex.quote(work_dir)}/probe_cross_domain.py"
      )
      iso_out = vm.succeed(f"python3 {shlex.quote(HOST_ISOLATION_TEST_PY)}")
      assert "HOST_DOMAIN_ISOLATION_OK" in iso_out, iso_out

      # Cross-domain BROKER_SOCK probe runs from inside `reapi-pub` (shifted slot UID range).
      guest_iso_out = run_as(
          "alice",
          f"aos-sandbox exec reapi-pub -- {shlex.quote(PYTHON_PKG + '/bin/python3')} /work/probe_cross_domain.py",
          timeout=60,
      )
      assert "GUEST_CROSS_DOMAIN_ISOLATION_OK" in guest_iso_out, guest_iso_out

      # Unprivileged host user (`nobody`, UID 65534) MUST be rejected on both sockets (C5 + C6).
      for restricted_sock in [
          f"/run/aos-sandbox/{reapi_pub_id}/reapi.sock",
          "/run/terraned/reapi/reapi.sock",
      ]:
          vm.fail(
              "setpriv --reuid=65534 --regid=65534 --clear-groups "
              f"python3 -c {shlex.quote(f'import socket; s = socket.socket(socket.AF_UNIX); s.connect({restricted_sock!r}); s.close()')}"
          )

      # 6b. Verify `terraned` multi-domain REAPI CAS + ActionCache entries survive
      #     a full `systemctl restart terraned.service` via durable WAL replay.
      vm.succeed(textwrap.dedent("""
          set -eu
          systemctl stop terraned.service
          rm -f /run/terraned/reapi/reapi.sock
          systemctl start terraned.service
          for _ in $(seq 1 100); do
            if python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect("/run/terraned/reapi/reapi.sock"); s.close()' 2>/dev/null; then
              break
            fi
            sleep 0.1
          done
      """).strip())
      vm.wait_until_succeeds("systemctl is-active --quiet terraned.service")
      restart_out = vm.succeed(f"python3 {shlex.quote(HOST_RESTART_PERSISTENCE_PY)}")
      assert "HOST_TERRANED_RESTART_PERSISTENCE_OK" in restart_out, restart_out

      # 7. Verify `terrane-cached` `AcquireLease` + `ExtendLease` + `terrane-gc --once`.
      assert "LEASE_EXTEND_OK" in vm.succeed(f"python3 {shlex.quote(LEASE_TEST_PY)}")
      vm.succeed("terrane-gc --fs-root /var/lib/terrane/store --once")

      # Cleanly stop & remove the sandbox.
      run_as("alice", "aos-sandbox stop reapi-pub")
      run_as("alice", "aos-sandbox remove reapi-pub")
      print("SANDBOX_REAPI_TERRANE_VM_TEST_PASSED")
    '';
  }
