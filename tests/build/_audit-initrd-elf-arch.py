"""Audit ELF binaries inside finalized initrd archives for target architecture matches.

Parses single- and multi-segment Linux initrd archives directly in memory
(skipping NUL alignment padding between segments): uncompressed SVR4 newc/crc
cpio (`070701`/`070702`), zstd-compressed segments (`28 b5 2f fd`), and
gzip-compressed segments (`1f 8b`). Unknown segment magic or trailing non-NUL
bytes fail closed.

For every regular file entry (`stat.S_ISREG(mode)`) carrying the ELF magic
header (`0x7f 'E' 'L' 'F'`), validates the full 20-byte ELF identification and
header (`ei_class`, `ei_data`, and `e_machine`) and fails closed on truncated
ELF payloads or any architecture mismatch — catching cross-build leaks such as
x86_64 (`EM_X86_64 = 62`) binaries inside an aarch64 (`EM_AARCH64 = 183`)
initrd without extracting files to disk or traversing symlinks.
"""

import argparse
import json
import stat
import struct
import subprocess
import sys
import zlib

ELF_MAGIC = b"\x7fELF"
CPIO_MAGICS = (b"070701", b"070702")
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
GZIP_MAGIC = b"\x1f\x8b"
CPIO_HEADER_LEN = 110

ELF_CLASS_NAMES = {
    1: "ELFCLASS32",
    2: "ELFCLASS64",
}

ELF_DATA_NAMES = {
    1: "ELFDATA2LSB",
    2: "ELFDATA2MSB",
}

ELF_MACHINE_NAMES = {
    3: "EM_386",
    40: "EM_ARM",
    62: "EM_X86_64",
    183: "EM_AARCH64",
    243: "EM_RISCV",
}


def class_label(ei_class: int) -> str:
    return f"{ELF_CLASS_NAMES.get(ei_class, f'ELFCLASS_UNKNOWN_{ei_class}')} ({ei_class})"


def data_label(ei_data: int) -> str:
    return f"{ELF_DATA_NAMES.get(ei_data, f'ELFDATA_UNKNOWN_{ei_data}')} ({ei_data})"


def machine_label(e_machine: int) -> str:
    return f"{ELF_MACHINE_NAMES.get(e_machine, f'EM_UNKNOWN_{e_machine}')} ({e_machine})"


def align4(offset: int) -> int:
    return (offset + 3) & ~3


def inspect_elf_header(payload: bytes):
    """Returns (ei_class, ei_data, e_machine) for an ELF payload, or None if non-ELF.

    Fails closed when a payload starts with the 4-byte ELF magic but is shorter
    than 20 bytes or uses an unsupported EI_DATA byte-order encoding.
    """
    if not payload.startswith(ELF_MAGIC):
        return None
    if len(payload) < 20:
        raise ValueError(f"truncated ELF header ({len(payload)} bytes < 20)")
    ei_class = payload[4]
    ei_data = payload[5]
    if ei_data == 1:
        endian = "<"
    elif ei_data == 2:
        endian = ">"
    else:
        raise ValueError(f"unsupported ELF data encoding {ei_data}")
    _e_type, e_machine = struct.unpack(endian + "HH", payload[16:20])
    return (ei_class, ei_data, e_machine)


def parse_cpio_segment(buf: memoryview, offset: int):
    """Parses one SVR4 newc/crc cpio segment until TRAILER!!!.

    Returns (entries, next_offset) where each entry is (path, mode, payload_bytes).
    Only regular file entries (`stat.S_ISREG(mode)`) with non-empty payloads are
    returned; symlinks, directories, device nodes, and deferred zero-byte
    hardlink placeholders are skipped safely without touching the filesystem.
    """
    total = len(buf)
    entries = []
    pos = offset

    while pos < total:
        if pos + CPIO_HEADER_LEN > total:
            raise ValueError(f"truncated cpio header at offset {pos}")
        magic = bytes(buf[pos : pos + 6])
        if magic not in CPIO_MAGICS:
            raise ValueError(f"unexpected cpio magic {magic!r} at offset {pos}")

        try:
            mode = int(bytes(buf[pos + 14 : pos + 22]), 16)
            filesize = int(bytes(buf[pos + 54 : pos + 62]), 16)
            namesize = int(bytes(buf[pos + 94 : pos + 102]), 16)
        except ValueError as err:
            raise ValueError(f"malformed cpio hex header at offset {pos}: {err}") from err

        if namesize < 1:
            raise ValueError(f"invalid zero namesize in cpio entry at offset {pos}")

        name_start = pos + CPIO_HEADER_LEN
        name_end = name_start + namesize
        if name_end > total:
            raise ValueError(f"truncated cpio filename at offset {pos}")
        raw_name = bytes(buf[name_start:name_end])
        if not raw_name.endswith(b"\x00"):
            raise ValueError(f"unterminated cpio filename at offset {pos}")
        name = raw_name[:-1].decode("utf-8", errors="surrogateescape")

        data_start = align4(name_end)
        data_end = data_start + filesize
        if data_end > total:
            raise ValueError(f"truncated cpio payload for {name!r} at offset {pos}")
        next_pos = align4(data_end)

        if name == "TRAILER!!!":
            if filesize != 0:
                raise ValueError(f"non-empty cpio TRAILER!!! at offset {pos}")
            return entries, next_pos

        if stat.S_ISREG(mode) and filesize > 0:
            entries.append((name, bytes(buf[data_start:data_end])))

        pos = next_pos

    raise ValueError(f"cpio segment starting at offset {offset} reached EOF without TRAILER!!!")


def parse_cpio_stream(data: bytes):
    """Parses one or more concatenated cpio segments separated by NUL padding."""
    view = memoryview(data)
    total = len(view)
    offset = 0
    all_entries = []
    segment_count = 0

    while offset < total:
        while offset < total and view[offset] == 0:
            offset += 1
        if offset == total:
            break
        if bytes(view[offset : offset + 6]) not in CPIO_MAGICS:
            snippet = bytes(view[offset : offset + 8]).hex()
            raise ValueError(
                f"trailing non-cpio bytes in decompressed stream at offset {offset}: {snippet}"
            )
        entries, offset = parse_cpio_segment(view, offset)
        all_entries.extend(entries)
        segment_count += 1

    if segment_count == 0:
        raise ValueError("decompressed cpio stream contained zero cpio segments")
    return all_entries, segment_count


def decompress_zstd(raw_slice: bytes, zstd_bin: str) -> bytes:
    """Decompresses a zstd initrd slice without stripping significant 0x00 frame bytes."""
    candidate = raw_slice
    first_error = None

    while True:
        proc = subprocess.run(
            [zstd_bin, "-dc"],
            input=candidate,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout

        if first_error is None:
            stderr_text = proc.stderr.decode("utf-8", errors="replace").strip()
            first_error = (proc.returncode, stderr_text)

        # Linux allows NUL alignment padding after the final compressed initrd
        # segment, whereas a valid zstd frame can also legitimately end in 0x00
        # (for example, in its XXH64 Content_Checksum). Strip at most one
        # trailing NUL byte per retry so valid 0x00 frame bytes are preserved.
        if not candidate.endswith(b"\x00"):
            break
        candidate = candidate[:-1]

    returncode, stderr_text = first_error
    raise RuntimeError(f"zstd decompression failed (exit {returncode}): {stderr_text}")


def parse_initrd_archive(raw: bytes, zstd_bin: str):
    """Parses all segments of a possibly concatenated initrd archive."""
    view = memoryview(raw)
    total = len(view)
    offset = 0
    all_entries = []
    segments = 0

    while offset < total:
        while offset < total and view[offset] == 0:
            offset += 1
        if offset == total:
            break

        if bytes(view[offset : offset + 6]) in CPIO_MAGICS:
            entries, offset = parse_cpio_segment(view, offset)
            all_entries.extend(entries)
            segments += 1
        elif bytes(view[offset : offset + 4]) == ZSTD_MAGIC:
            # zstd -dc decodes one or more contiguous zstd frames; any trailing
            # non-zstd garbage fails closed in zstd itself.
            decompressed = decompress_zstd(bytes(view[offset:]), zstd_bin)
            entries, inner_segments = parse_cpio_stream(decompressed)
            all_entries.extend(entries)
            segments += inner_segments
            offset = total
        elif bytes(view[offset : offset + 2]) == GZIP_MAGIC:
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
            decompressed = decompressor.decompress(bytes(view[offset:]))
            decompressed += decompressor.flush()
            if not decompressor.eof:
                raise ValueError(f"truncated gzip initrd segment at offset {offset}")
            entries, inner_segments = parse_cpio_stream(decompressed)
            all_entries.extend(entries)
            segments += inner_segments
            consumed = (total - offset) - len(decompressor.unused_data)
            if consumed <= 0:
                raise ValueError(f"gzip initrd segment at offset {offset} made no progress")
            offset += consumed
        else:
            snippet = bytes(view[offset : offset + 8]).hex()
            raise ValueError(
                f"unknown initrd segment magic at offset {offset}: 0x{snippet}"
            )

    if segments == 0:
        raise ValueError("initrd archive contained zero segments")
    return all_entries, segments


def audit_initrd(
    label: str,
    archive_path: str,
    expected_class: int,
    expected_data: int,
    expected_machine: int,
    zstd_bin: str,
):
    with open(archive_path, "rb") as handle:
        raw = handle.read()

    entries, segments = parse_initrd_archive(raw, zstd_bin)
    audited = 0
    mismatches = []

    for path, payload in entries:
        try:
            header = inspect_elf_header(payload)
        except ValueError as err:
            audited += 1
            mismatches.append(
                {
                    "initrd": label,
                    "path": path,
                    "error": str(err),
                }
            )
            continue

        if header is None:
            continue
        audited += 1
        ei_class, ei_data, e_machine = header
        if (
            ei_class != expected_class
            or ei_data != expected_data
            or e_machine != expected_machine
        ):
            mismatches.append(
                {
                    "initrd": label,
                    "path": path,
                    "eiClass": ei_class,
                    "eiClassName": class_label(ei_class),
                    "eiData": ei_data,
                    "eiDataName": data_label(ei_data),
                    "eMachine": e_machine,
                    "eMachineName": machine_label(e_machine),
                }
            )

    if audited == 0:
        raise RuntimeError(f"initrd '{label}' ({archive_path}) contained zero ELF binaries")
    return audited, segments, mismatches


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit finalized initrd ELF class, endianness, and e_machine values"
    )
    parser.add_argument("--expected-class", type=int, default=2)
    parser.add_argument("--expected-data", type=int, default=1)
    parser.add_argument("--expected-machine", type=int, required=True)
    parser.add_argument("--expected-name", required=True)
    parser.add_argument("--zstd", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--initrd", action="append", required=True, help="LABEL=PATH")
    args = parser.parse_args()

    results = {}
    all_mismatches = []
    for entry in args.initrd:
        if "=" not in entry:
            raise ValueError(f"expected LABEL=PATH for --initrd, got {entry!r}")
        label, archive_path = entry.split("=", 1)
        audited, segments, mismatches = audit_initrd(
            label,
            archive_path,
            args.expected_class,
            args.expected_data,
            args.expected_machine,
            args.zstd,
        )
        results[label] = {
            "cpioSegments": segments,
            "elfFilesAudited": audited,
            "mismatches": len(mismatches),
        }
        all_mismatches.extend(mismatches)

    if all_mismatches:
        sys.stderr.write(
            f"ERROR: found {len(all_mismatches)} invalid or mismatched ELF binary(ies) "
            f"(expected {class_label(args.expected_class)}, "
            f"{data_label(args.expected_data)}, "
            f"{args.expected_name} ({args.expected_machine})):\n"
        )
        for item in all_mismatches:
            if "error" in item:
                sys.stderr.write(
                    f"  [{item['initrd']}] {item['path']}: {item['error']}\n"
                )
            else:
                sys.stderr.write(
                    f"  [{item['initrd']}] {item['path']}: "
                    f"{item['eiClassName']}, {item['eiDataName']}, {item['eMachineName']}\n"
                )
        return 1

    report = {
        "schema": "aos.initrd-elf-architecture-audit/v1",
        "expectedClass": args.expected_class,
        "expectedClassName": ELF_CLASS_NAMES.get(
            args.expected_class, f"ELFCLASS_UNKNOWN_{args.expected_class}"
        ),
        "expectedData": args.expected_data,
        "expectedDataName": ELF_DATA_NAMES.get(
            args.expected_data, f"ELFDATA_UNKNOWN_{args.expected_data}"
        ),
        "expectedMachine": args.expected_machine,
        "expectedMachineName": args.expected_name,
        "initrds": results,
        "totalElfFilesAudited": sum(item["elfFilesAudited"] for item in results.values()),
        "mismatches": 0,
    }
    with open(args.report, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
