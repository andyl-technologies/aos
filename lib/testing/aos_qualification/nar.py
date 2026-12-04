"""Shared Nix-base32, NAR wire encoding, narinfo parsing, and closure helpers."""

from __future__ import annotations

import base64
import pathlib
import re
import struct
from dataclasses import dataclass
from typing import Any, BinaryIO, Callable, Sequence

EXPORT_MAGIC = 0x4558494E
NIX_BASE32 = "0123456789abcdfghijklmnpqrsvwxyz"
STORE_PATH = re.compile(
    rf"^/nix/store/[{NIX_BASE32}]{{32}}-[A-Za-z0-9+._?=-]+$"
)


def one(values: list[Any], label: str) -> Any:
    """Returns the only matching value or fails closed."""

    if len(values) != 1:
        raise RuntimeError(f"expected exactly one {label}, found {len(values)}")
    return values[0]


def write_u64(destination: BinaryIO, value: int) -> None:
    """Writes one little-endian unsigned 64-bit Nix wire integer."""

    destination.write(struct.pack("<Q", value))


def write_nix_string(destination: BinaryIO, value: str) -> None:
    """Writes one string using Nix's 8-byte aligned wire encoding."""

    encoded = value.encode()
    write_u64(destination, len(encoded))
    destination.write(encoded)
    destination.write(b"\0" * ((8 - len(encoded) % 8) % 8))


def write_export_trailer(
    destination: BinaryIO,
    store_path: str,
    references: Sequence[str],
    deriver: str = "",
) -> None:
    """Writes the Nix ``--export`` / ``--import`` per-path metadata trailer."""

    write_u64(destination, EXPORT_MAGIC)
    write_nix_string(destination, store_path)
    write_u64(destination, len(references))
    for reference in references:
        write_nix_string(destination, reference)
    write_nix_string(destination, deriver)
    write_u64(destination, 0)


def decode_nix_base32(encoded: str) -> bytes:
    """Decodes Nix's reverse-digit, little-endian base32 representation."""

    decoded = bytearray(len(encoded) * 5 // 8)
    for index, character in enumerate(reversed(encoded)):
        try:
            digit = NIX_BASE32.index(character)
        except ValueError as error:
            raise RuntimeError("invalid Nix-base32 SHA-256 identity") from error
        bit = index * 5
        byte_index, shift = divmod(bit, 8)
        if byte_index >= len(decoded):
            raise RuntimeError("invalid Nix-base32 SHA-256 length")
        decoded[byte_index] |= (digit << shift) & 0xFF
        carry = digit >> (8 - shift)
        if byte_index + 1 < len(decoded):
            decoded[byte_index + 1] |= carry
        elif carry:
            raise RuntimeError("noncanonical Nix-base32 SHA-256 identity")
    return bytes(decoded)


def canonical_sha256(value: str) -> str:
    """Normalizes a hexadecimal, SRI, or Nix-base32 SHA-256 identity."""

    if value.startswith("sha256-"):
        try:
            decoded = base64.b64decode(value.removeprefix("sha256-"), validate=True)
        except ValueError as error:
            raise RuntimeError("invalid SRI SHA-256 identity") from error
    elif value.startswith("sha256:"):
        encoded = value.removeprefix("sha256:")
        if len(encoded) == 64 and re.fullmatch(r"[0-9A-Fa-f]{64}", encoded):
            decoded = bytes.fromhex(encoded)
        elif len(encoded) == 52:
            decoded = decode_nix_base32(encoded)
        else:
            raise RuntimeError("invalid SHA-256 identity")
    else:
        raise RuntimeError("SHA-256 identity lacks an accepted prefix")
    if len(decoded) != 32:
        raise RuntimeError("SHA-256 identity does not contain 32 bytes")
    return "sha256:" + decoded.hex()


@dataclass(frozen=True)
class NarInfo:
    """Carries the signed import identity parsed from one narinfo object."""

    store_path: str
    nar_hash: str
    nar_size: int | None
    references: tuple[str, ...]
    deriver: str | None
    compression: str

    @classmethod
    def parse(cls, path: pathlib.Path, *, require_nar_size: bool = True) -> "NarInfo":
        """Parses the bounded narinfo fields needed for local import."""

        fields: dict[str, list[str]] = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            key, separator, value = line.partition(":")
            key = key.strip()
            value = value.strip()
            if not separator or not key:
                raise RuntimeError(f"invalid narinfo line in {path}: {line!r}")
            fields.setdefault(key, []).append(value)

        def required(name: str) -> str:
            return one(fields.get(name, []), f"narinfo {name}")

        store_path = required("StorePath")
        if not STORE_PATH.fullmatch(store_path):
            raise RuntimeError("narinfo contains an invalid store path")

        reference_fields = fields.get("References", [])
        if len(reference_fields) > 1:
            raise RuntimeError("narinfo repeats References")
        references = tuple(
            f"/nix/store/{value}"
            for value in (reference_fields[0] if reference_fields else "").split()
        )
        if any(not STORE_PATH.fullmatch(value) for value in references):
            raise RuntimeError("narinfo contains an invalid reference")

        deriver_fields = fields.get("Deriver", [])
        if len(deriver_fields) > 1:
            raise RuntimeError("narinfo repeats Deriver")
        deriver_value = deriver_fields[0] if deriver_fields else ""
        deriver = None if deriver_value in {"", "unknown-deriver"} else deriver_value
        if deriver is not None and not deriver.startswith("/nix/store/"):
            deriver = f"/nix/store/{deriver}"
        if deriver is not None and (
            not STORE_PATH.fullmatch(deriver) or not deriver.endswith(".drv")
        ):
            raise RuntimeError("narinfo contains an invalid deriver")

        compression = required("Compression")
        if compression not in {"none", "zstd"}:
            raise RuntimeError(
                f"unsupported qualification NAR compression {compression!r}"
            )

        nar_size: int | None = None
        if require_nar_size or "NarSize" in fields:
            try:
                nar_size = int(required("NarSize"))
            except ValueError as error:
                raise RuntimeError("narinfo contains an invalid NarSize") from error
            if nar_size <= 0:
                raise RuntimeError("narinfo contains a non-positive NarSize")

        return cls(
            store_path=store_path,
            nar_hash=required("NarHash"),
            nar_size=nar_size,
            references=references,
            deriver=deriver,
            compression=compression,
        )


def resolve_nar_closure(
    artifacts: dict[str, dict[str, Any]],
    objects: dict[str, str],
    root_artifact_ids: list[str],
    *,
    validate_object: Callable[[dict[str, Any]], None] | None = None,
    require_nar_size: bool = True,
    allow_self_reference: bool = True,
) -> tuple[dict[str, NarInfo], dict[str, str]]:
    """Resolves exact narinfo identities and recursive Contains edges."""

    infos: dict[str, NarInfo] = {}
    artifact_ids: dict[str, str] = {}
    visited: set[str] = set()
    active: set[str] = set()

    def store_path_for_artifact(artifact_id: str) -> str:
        artifact = artifacts[artifact_id]
        declared = artifact.get("store_path")
        if declared is not None:
            return declared
        authenticated = [
            relation["target"]
            for relation in artifact.get("relationships", [])
            if relation.get("relation") == "authenticated-by"
        ]
        narinfo_id = one(authenticated, f"narinfo relationship for {artifact_id}")
        return NarInfo.parse(
            pathlib.Path(objects[narinfo_id]),
            require_nar_size=require_nar_size,
        ).store_path

    def visit(artifact_id: str) -> None:
        if artifact_id in visited:
            return
        if artifact_id in active:
            raise RuntimeError("package NAR graph contains a cycle")
        active.add(artifact_id)

        artifact = artifacts.get(artifact_id)
        if artifact is None:
            raise RuntimeError(f"package closure artifact {artifact_id} is missing")
        if artifact.get("media_type") != "application/x-nix-nar":
            raise RuntimeError(f"package closure artifact {artifact_id} is not a NAR")
        if validate_object is not None:
            validate_object(artifact)

        authenticated = [
            relation["target"]
            for relation in artifact.get("relationships", [])
            if relation.get("relation") == "authenticated-by"
        ]
        narinfo_id = one(authenticated, f"narinfo relationship for {artifact_id}")
        narinfo_artifact = artifacts.get(narinfo_id)
        if narinfo_artifact is None or narinfo_artifact.get("kind") != "nar-info":
            raise RuntimeError(f"package closure artifact {artifact_id} lacks narinfo")
        if validate_object is not None:
            validate_object(narinfo_artifact)

        narinfo = NarInfo.parse(
            pathlib.Path(objects[narinfo_id]),
            require_nar_size=require_nar_size,
        )
        if artifact.get("compression") != narinfo.compression:
            raise RuntimeError(
                f"artifact and narinfo compression differ for {artifact_id}"
            )
        declared_path = artifact.get("store_path")
        if declared_path is not None and declared_path != narinfo.store_path:
            raise RuntimeError(f"artifact and narinfo paths differ for {artifact_id}")
        if narinfo.store_path in infos:
            raise RuntimeError("package closure repeats a Nix store path")
        infos[narinfo.store_path] = narinfo
        artifact_ids[narinfo.store_path] = artifact_id

        contained = [
            relation["target"]
            for relation in artifact.get("relationships", [])
            if relation.get("relation") == "contains"
        ]
        for dependency_id in contained:
            # Nix records an ordinary self-reference for some outputs. When
            # enabled, the edge is already resolved by the current visit.
            if allow_self_reference and dependency_id == artifact_id:
                continue
            visit(dependency_id)
        expected_references = tuple(
            sorted(store_path_for_artifact(value) for value in contained)
        )
        if tuple(sorted(narinfo.references)) != expected_references:
            raise RuntimeError(
                f"narinfo references differ from Contains edges for {artifact_id}"
            )
        active.remove(artifact_id)
        visited.add(artifact_id)

    for artifact_id in root_artifact_ids:
        visit(artifact_id)

    return infos, artifact_ids
