"""Common evidence serialization, digest, and subprocess utilities."""

from __future__ import annotations

import hashlib
import json
import pathlib
import stat
import subprocess
from typing import Any

HASH_CHUNK_BYTES = 8 * 1024 * 1024
MAX_I_JSON_INTEGER = (1 << 53) - 1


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


def canonical_ascii(value: Any, *, trailing_newline: bool = False) -> bytes:
    """Encodes a value in ASCII-escaped canonical JSON form."""

    return canonical(value, ensure_ascii=True, trailing_newline=trailing_newline)


def sha256_bytes(data: bytes) -> str:
    """Computes a ``sha256:``-prefixed SHA-256 digest of raw bytes."""

    return "sha256:" + hashlib.sha256(data).hexdigest()


def raw_hex_digest(
    value: Any,
    *,
    ensure_ascii: bool = False,
    trailing_newline: bool = False,
) -> str:
    """Computes a lowercase hex SHA-256 digest of canonical JSON bytes."""

    return hashlib.sha256(
        canonical(
            value,
            ensure_ascii=ensure_ascii,
            trailing_newline=trailing_newline,
        )
    ).hexdigest()


def ascii_hex_digest(value: Any, *, trailing_newline: bool = False) -> str:
    """Computes a lowercase hex SHA-256 digest of ASCII canonical JSON bytes."""

    return raw_hex_digest(
        value,
        ensure_ascii=True,
        trailing_newline=trailing_newline,
    )


def raw_digest(value: Any) -> str:
    """Computes a raw canonical SHA-256 identity prefixed with ``sha256:``."""

    return "sha256:" + raw_hex_digest(value)


def digest(domain: str, value: Any) -> str:
    """Computes a domain-separated canonical SHA-256 identity."""

    hashed = hashlib.sha256()
    hashed.update(domain.encode())
    hashed.update(b"\0")
    hashed.update(canonical(value))
    return "sha256:" + hashed.hexdigest()


def strict_canonical(value: Any) -> bytes:
    """Validates integer-only I-JSON constraints and encodes canonical JSON."""

    validate_json_value(value)
    return canonical(value)


def strict_digest(domain: str, value: Any) -> str:
    """Validates integer-only I-JSON constraints and computes a domain digest."""

    validate_json_value(value)
    return digest(domain, value)


def write_strict_canonical(path: pathlib.Path, value: Any) -> None:
    """Writes validated canonical JSON with a trailing newline."""

    path.write_bytes(strict_canonical(value) + b"\n")


def unique_object(
    pairs: list[tuple[str, Any]],
    *,
    error_type: type[Exception] = RuntimeError,
    label: str = "JSON object",
    duplicate_message: str | None = None,
) -> dict[str, Any]:
    """Builds one JSON object while rejecting repeated member names."""

    value: dict[str, Any] = {}
    for key, child in pairs:
        if key in value:
            raise error_type(
                duplicate_message
                if duplicate_message is not None
                else f"{label} repeats member {key!r}"
            )
        value[key] = child
    return value


def validate_json_value(
    value: Any,
    *,
    error_type: type[Exception] = RuntimeError,
) -> None:
    """Enforces the AOS integer-only I-JSON value constraints."""

    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        if abs(value) > MAX_I_JSON_INTEGER:
            raise error_type("JSON integer is outside the exact I-JSON range")
        return
    if isinstance(value, list):
        for child in value:
            validate_json_value(child, error_type=error_type)
        return
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str) or not key.isascii():
                raise error_type("JSON object member name is not ASCII")
            validate_json_value(child, error_type=error_type)
        return
    raise error_type(f"JSON contains unsupported value type {type(value).__name__}")


def decode_strict_json(
    raw: bytes,
    label: str,
    *,
    error_type: type[Exception] = RuntimeError,
) -> Any:
    """Decodes strict I-JSON without duplicate keys, floats, or extensions."""

    def reject_non_integer(value: str) -> None:
        raise error_type(f"JSON contains unsupported number {value!r}")

    try:
        value = json.loads(
            raw,
            object_pairs_hook=lambda pairs: unique_object(
                pairs, error_type=error_type
            ),
            parse_float=reject_non_integer,
            parse_constant=reject_non_integer,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, error_type) as error:
        raise error_type(f"invalid {label} JSON") from error
    validate_json_value(value, error_type=error_type)
    return value


def read_strict_json(
    path: pathlib.Path,
    *,
    error_type: type[Exception] = RuntimeError,
) -> Any:
    """Reads a strict I-JSON document from an exact path."""

    with path.open("rb") as source:
        return decode_strict_json(source.read(), str(path), error_type=error_type)


def read_unique_json(
    path: pathlib.Path,
    *,
    label: str = "JSON document",
    max_bytes: int | None = None,
    error_type: type[Exception] = RuntimeError,
    no_follow_symlink: bool = False,
    duplicate_message: str | None = None,
) -> Any:
    """Reads one bounded JSON document while rejecting duplicate object keys."""

    if no_follow_symlink:
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or (
            max_bytes is not None and metadata.st_size > max_bytes
        ):
            raise error_type(f"{label} is not a bounded regular file")
        with path.open("rb") as source:
            raw = source.read(max_bytes + 1) if max_bytes is not None else source.read()
    else:
        raw = path.read_bytes()

    if max_bytes is not None and len(raw) > max_bytes:
        raise error_type(f"{label} exceeds its size bound")

    try:
        return json.loads(
            raw,
            object_pairs_hook=lambda pairs: unique_object(
                pairs,
                error_type=error_type,
                label=label,
                duplicate_message=duplicate_message,
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise error_type(f"{label} is not valid JSON") from error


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
