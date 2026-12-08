"""Bounded zstd decoding and deterministic newc cpio reading for recovery initrds."""

from __future__ import annotations

import os
import pathlib
import subprocess

from .env import MAX_RECOVERY_EXECUTABLE_BYTES, MAX_RECOVERY_INITRD_BYTES


def decode_zstd_bounded(
    source: pathlib.Path,
    destination: pathlib.Path,
    *,
    zstd_bin: str,
) -> None:
    """Decodes one recovery initrd without allowing unbounded output."""

    process = subprocess.Popen(
        [zstd_bin, "-q", "-d", "-c", str(source)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if process.stdout is None:
        raise RuntimeError("zstd decoder did not expose the recovery initrd")
    decoded_size = 0
    try:
        with destination.open("xb") as output:
            while block := process.stdout.read(8 * 1024 * 1024):
                decoded_size += len(block)
                if decoded_size > MAX_RECOVERY_INITRD_BYTES:
                    process.kill()
                    process.wait()
                    if process.stderr is not None:
                        process.stderr.close()
                    raise RuntimeError(
                        "recovery initrd exceeds its decompressed size limit"
                    )
                output.write(block)
    finally:
        process.stdout.close()
    stderr = process.stderr.read() if process.stderr is not None else b""
    if process.wait() != 0:
        raise RuntimeError(
            "zstd failed while decoding the recovery initrd: "
            + stderr[-64 * 1024 :].decode(errors="replace")
        )


def read_newc_entries(
    archive: pathlib.Path,
    selected_names: set[str],
) -> dict[str, tuple[int, bytes]]:
    """Reads selected paths from a newc archive without filesystem extraction."""

    entries: dict[str, tuple[int, bytes]] = {}
    seen: set[str] = set()
    archive_size = archive.stat().st_size
    if archive_size > MAX_RECOVERY_INITRD_BYTES:
        raise RuntimeError("recovery initrd exceeds its decompressed size limit")
    with archive.open("rb") as source:
        while source.tell() < archive_size:
            header = source.read(110)
            if len(header) != 110 or header[:6] != b"070701":
                raise RuntimeError("recovery initrd is not a deterministic newc archive")
            try:
                fields = [
                    int(header[offset : offset + 8], 16)
                    for offset in range(6, 110, 8)
                ]
            except ValueError as error:
                raise RuntimeError("recovery initrd has a malformed newc header") from error
            mode = fields[1]
            file_size = fields[6]
            name_size = fields[11]
            if not 1 <= name_size <= 4096 or file_size > archive_size:
                raise RuntimeError("recovery initrd has an invalid newc entry size")

            raw_name = source.read(name_size)
            if len(raw_name) != name_size or not raw_name.endswith(b"\0"):
                raise RuntimeError("recovery initrd has a truncated newc name")
            try:
                name = raw_name[:-1].decode("utf-8")
            except UnicodeDecodeError as error:
                raise RuntimeError("recovery initrd path is not UTF-8") from error
            normalized = name.removeprefix("./")
            parts = pathlib.PurePosixPath(normalized).parts
            if (
                not normalized
                or normalized.startswith("/")
                or ".." in parts
                or normalized in seen
                or "\0" in normalized
                or (
                    normalized != "."
                    and str(pathlib.PurePosixPath(normalized)) != normalized
                )
            ):
                raise RuntimeError("recovery initrd has an unsafe or duplicate path")
            seen.add(normalized)

            name_padding = -(110 + name_size) % 4
            if len(source.read(name_padding)) != name_padding:
                raise RuntimeError("recovery initrd has truncated name padding")
            if normalized == "TRAILER!!!":
                if file_size != 0:
                    raise RuntimeError("recovery initrd has data after its newc trailer")
                while trailing := source.read(1024 * 1024):
                    if any(trailing):
                        raise RuntimeError("recovery initrd has data after its newc trailer")
                break

            remaining = archive_size - source.tell()
            data_padding = -file_size % 4
            if file_size + data_padding > remaining:
                raise RuntimeError("recovery initrd entry extends beyond the archive")
            if normalized in selected_names:
                if file_size > MAX_RECOVERY_EXECUTABLE_BYTES:
                    raise RuntimeError("recovery package binding entry exceeds its size limit")
                contents = source.read(file_size)
                if len(contents) != file_size:
                    raise RuntimeError("recovery initrd has truncated file data")
                entries[normalized] = (mode, contents)
            else:
                source.seek(file_size, os.SEEK_CUR)
            if len(source.read(data_padding)) != data_padding:
                raise RuntimeError("recovery initrd has truncated data padding")
        else:
            raise RuntimeError("recovery initrd omits its newc trailer")

    if set(entries) != selected_names:
        raise RuntimeError("recovery initrd omits a package binding path")
    return entries
