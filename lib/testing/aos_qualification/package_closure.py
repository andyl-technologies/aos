"""Signed NAR closure import, realized store-graph, and permission verification."""

from __future__ import annotations

import hashlib
import os
import pathlib
import stat
import subprocess
from typing import Any, BinaryIO

from .common import run_bytes as run
from .nar import (
    NarInfo,
    canonical_sha256,
    write_export_trailer,
    write_u64,
)


def import_nar(
    transport: pathlib.Path,
    info: NarInfo,
    *,
    nix_store: str,
    zstd: str,
) -> str:
    """Streams one signed NAR object into `nix-store --import` and checks its hash."""

    process = subprocess.Popen(
        [nix_store, "--import"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if process.stdin is None:
        raise RuntimeError("nix-store import did not expose stdin")
    write_u64(process.stdin, 1)
    hashed = hashlib.sha256()

    decoder: subprocess.Popen[bytes] | None = None
    if info.compression == "zstd":
        decoder = subprocess.Popen(
            [zstd, "-q", "-d", "-c", str(transport)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if decoder.stdout is None:
            raise RuntimeError("zstd decoder did not expose stdout")
        source: BinaryIO = decoder.stdout
    else:
        source = transport.open("rb")

    with source:
        while block := source.read(8 * 1024 * 1024):
            hashed.update(block)
            process.stdin.write(block)
    if decoder is not None:
        decoder_stderr = decoder.stderr.read() if decoder.stderr is not None else b""
        decoder_returncode = decoder.wait()
        if decoder_returncode != 0:
            process.kill()
            raise RuntimeError(
                "zstd failed while decoding a qualification NAR: "
                + decoder_stderr[-64 * 1024 :].decode(errors="replace")
            )

    write_export_trailer(
        process.stdin,
        info.store_path,
        info.references,
        info.deriver or "",
    )
    write_u64(process.stdin, 0)
    process.stdin.close()
    process.stdin = None
    stdout, stderr = process.communicate(timeout=1800)
    if process.returncode != 0:
        raise RuntimeError(
            f"nix-store rejected {info.store_path}: "
            + stderr[-64 * 1024 :].decode(errors="replace")
        )
    imported = [line for line in stdout.decode().splitlines() if line]
    if not imported or imported[-1] != info.store_path:
        raise RuntimeError("nix-store import returned another store path")

    observed_hash = "sha256:" + hashed.hexdigest()
    if canonical_sha256(info.nar_hash) != observed_hash:
        raise RuntimeError(f"uncompressed NAR differs from narinfo for {info.store_path}")
    return observed_hash


def import_closure(
    outputs: dict[str, str],
    closure: dict[str, NarInfo],
    closure_artifacts: dict[str, str],
    artifacts: dict[str, dict[str, Any]],
    objects: dict[str, str],
    *,
    nix_store: str,
    zstd: str,
) -> dict[str, str]:
    """Imports the exact downloaded NAR graph in dependency order."""

    imported: set[str] = set()
    imported_nar_hashes: dict[str, str] = {}

    def import_path(store_path: str) -> None:
        if store_path in imported:
            return
        info = closure[store_path]
        for reference in info.references:
            import_path(reference)
        artifact_id = closure_artifacts[store_path]
        artifact = artifacts[artifact_id]
        transport = pathlib.Path(objects[artifact_id])
        imported_nar_hashes[store_path] = import_nar(
            transport, info, nix_store=nix_store, zstd=zstd
        )
        declared_hash = artifact.get("nar_hash")
        if declared_hash is not None and canonical_sha256(
            declared_hash
        ) != imported_nar_hashes[store_path]:
            raise RuntimeError(f"uncompressed NAR hash differs for {artifact_id}")
        imported.add(store_path)

    for store_path in outputs.values():
        import_path(store_path)
    return imported_nar_hashes


def validate_store_graph(
    outputs: dict[str, str],
    closure: dict[str, NarInfo],
    *,
    nix_store: str,
) -> None:
    """Compares Nix's realized references with the signed NAR graph."""

    roots = sorted(outputs.values())
    requisites = set(
        run([nix_store, "--query", "--requisites", *roots])
        .stdout.decode()
        .splitlines()
    )
    if requisites != set(closure):
        raise RuntimeError("realized Nix closure differs from the signed manifest graph")
    for store_path, info in closure.items():
        references = tuple(
            sorted(
                run([nix_store, "--query", "--references", store_path])
                .stdout.decode()
                .splitlines()
            )
        )
        if references != tuple(sorted(info.references)):
            raise RuntimeError(f"Nix references differ for {store_path}")


def validate_mode(path: pathlib.Path) -> None:
    """Rejects group-writable or world-writable modes on an output path."""

    mode = path.stat().st_mode
    if mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise RuntimeError(f"package output contains a writable shared path: {path}")


def validate_permissions(outputs: dict[str, str]) -> None:
    """Rejects writable regular files or directories in subject outputs."""

    for output_name, store_path in outputs.items():
        root = pathlib.Path(store_path)
        if root.is_symlink() or not root.exists():
            raise RuntimeError(f"package output {output_name} was not imported")
        for directory, names, files in os.walk(root, followlinks=False):
            directory_path = pathlib.Path(directory)
            validate_mode(directory_path)
            for name in names + files:
                path = directory_path / name
                if not path.is_symlink():
                    validate_mode(path)
