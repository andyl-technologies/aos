"""Common evidence serialization, digest, and subprocess utilities."""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
from typing import Any

HASH_CHUNK_BYTES = 8 * 1024 * 1024


def canonical(
    value: Any,
    *,
    ensure_ascii: bool = False,
    trailing_newline: bool = False,
) -> bytes:
    """Encodes a value in the canonical JSON form used by release evidence."""

    encoded = json.dumps(
        value,
        ensure_ascii=ensure_ascii,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    if trailing_newline:
        return encoded + b"\n"
    return encoded


def raw_digest(value: Any) -> str:
    """Computes a raw canonical SHA-256 identity prefixed with ``sha256:``."""

    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def digest(domain: str, value: Any) -> str:
    """Computes a domain-separated canonical SHA-256 identity."""

    hashed = hashlib.sha256()
    hashed.update(domain.encode())
    hashed.update(b"\0")
    hashed.update(canonical(value))
    return "sha256:" + hashed.hexdigest()


def read_json(path: pathlib.Path) -> Any:
    """Reads one JSON document from an explicit local path."""

    with path.open("rb") as source:
        return json.load(source)


def hash_file(path: pathlib.Path) -> str:
    """Streams a file and returns its lowercase hex SHA-256 digest."""

    hashed = hashlib.sha256()
    with path.open("rb") as source:
        while block := source.read(HASH_CHUNK_BYTES):
            hashed.update(block)
    return hashed.hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    """Streams a file and returns its ``sha256:``-prefixed digest."""

    return "sha256:" + hash_file(path)


def run(
    arguments: list[str],
    *,
    timeout: int = 1800,
    error_type: type[Exception] = RuntimeError,
    include_status: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Runs a text-mode host command and retains its output on failure."""

    result = subprocess.run(
        arguments,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
    )
    if result.returncode != 0:
        if include_status:
            message = (
                f"command failed ({result.returncode}): {arguments!r}\n"
                f"{result.stdout}"
            )
        else:
            message = f"command failed: {arguments!r}\n{result.stdout}"
        raise error_type(message)
    return result


def run_bytes(
    arguments: list[str],
    *,
    environment: dict[str, str] | None = None,
    cwd: pathlib.Path | None = None,
    timeout: int = 1800,
    max_error_bytes: int = 64 * 1024,
) -> subprocess.CompletedProcess[bytes]:
    """Runs a binary-mode host command and retains bounded diagnostics on failure."""

    result = subprocess.run(
        arguments,
        cwd=cwd,
        env=environment,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )
    if result.returncode != 0:
        output = (result.stdout + result.stderr)[-max_error_bytes:].decode(
            errors="replace"
        )
        raise RuntimeError(
            f"command failed with status {result.returncode}: "
            f"{arguments!r}\n{output}"
        )
    return result
