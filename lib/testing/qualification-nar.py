"""Imports a manifest-bound NAR closure through an isolated Nix store.

The qualification coordinator has already verified the release envelope and
downloaded every related object. This module independently binds each NAR to
its manifest record and narinfo, restores it into a new local store, compares
the realized reference graph, and exports the exact imported closure for a
guest store.
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import selectors
import subprocess
import sys
import time
from typing import Any, BinaryIO, Callable

_SUPPORT_ROOT = pathlib.Path(__file__).resolve().parent
if (_SUPPORT_ROOT / "aos_qualification").is_dir() and str(_SUPPORT_ROOT) not in sys.path:
    sys.path.insert(0, str(_SUPPORT_ROOT))

from aos_qualification.common import run_bytes as run
from aos_qualification.nar import (
    NIX_BASE32,
    STORE_PATH,
    NarInfo,
    canonical_sha256,
    decode_nix_base32,
    one,
    resolve_nar_closure,
    write_export_trailer,
    write_nix_string,
    write_u64,
)

__all__ = [
    "NIX_BASE32",
    "STORE_PATH",
    "NarClosure",
    "NarInfo",
    "canonical_sha256",
    "decode_nix_base32",
    "one",
    "run",
    "write_nix_string",
]


class NarClosure:
    """Resolves and imports one manifest-authenticated Nix closure."""

    def __init__(
        self,
        artifacts: dict[str, dict[str, Any]],
        objects: dict[str, str],
        nix_store: str,
        zstd: str,
        store_root: pathlib.Path,
        validate_object: Callable[[dict[str, Any]], None],
    ) -> None:
        if store_root.exists():
            raise RuntimeError("isolated qualification store already exists")
        self.artifacts = artifacts
        self.objects = objects
        self.nix_store = nix_store
        self.zstd = zstd
        self.store_root = store_root
        self.validate_object = validate_object
        self.environment = os.environ.copy()
        self.environment["NIX_REMOTE"] = f"local?root={store_root}"
        self.infos: dict[str, NarInfo] = {}
        self.artifact_ids: dict[str, str] = {}
        self.imported_nar_hashes: dict[str, str] = {}
        self.initially_absent: list[str] = []

    def resolve(self, root_artifact_ids: list[str]) -> None:
        """Resolves exact narinfo identities and recursive Contains edges."""

        infos, artifact_ids = resolve_nar_closure(
            self.artifacts,
            self.objects,
            root_artifact_ids,
            validate_object=self.validate_object,
            require_nar_size=True,
            allow_self_reference=True,
        )
        self.infos.update(infos)
        self.artifact_ids.update(artifact_ids)

    def import_roots(self, roots: list[str]) -> None:
        """Imports the downloaded closure into an initially empty local store."""

        if not roots or any(root not in self.infos for root in roots):
            raise RuntimeError("qualification import roots are absent from the NAR graph")
        for root in roots:
            result = subprocess.run(
                [self.nix_store, "--check-validity", root],
                env=self.environment,
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            if result.returncode == 0:
                raise RuntimeError("candidate output was already present in isolated store")
            if result.returncode != 1:
                raise RuntimeError(
                    "could not inspect the isolated qualification store: "
                    + result.stderr[-64 * 1024 :].decode(errors="replace")
                )
            self.initially_absent.append(root)

        imported: set[str] = set()

        def import_path(store_path: str) -> None:
            if store_path in imported:
                return
            info = self.infos[store_path]
            for reference in info.references:
                if reference != store_path:
                    import_path(reference)
            artifact_id = self.artifact_ids[store_path]
            artifact = self.artifacts[artifact_id]
            transport = pathlib.Path(self.objects[artifact_id])
            observed = self._import_nar(transport, info)
            declared_hash = artifact.get("nar_hash")
            if declared_hash is not None and canonical_sha256(declared_hash) != observed:
                raise RuntimeError(f"uncompressed NAR hash differs for {artifact_id}")
            self.imported_nar_hashes[store_path] = observed
            imported.add(store_path)

        for root in roots:
            import_path(root)
        if imported != set(self.infos):
            raise RuntimeError("resolved package graph contains unreachable NARs")

        self._validate_store_graph(roots)

    def _import_nar(self, transport: pathlib.Path, info: NarInfo) -> str:
        import_stream = self.store_root.parent / (
            f"import-{pathlib.PurePosixPath(info.store_path).name}.export"
        )
        try:
            with import_stream.open("xb") as destination:
                write_u64(destination, 1)
                observed_hash = self._write_nar(transport, info, destination)
                write_export_trailer(
                    destination,
                    info.store_path,
                    info.references,
                    info.deriver or "",
                )
                write_u64(destination, 0)

            with import_stream.open("rb") as source:
                result = subprocess.run(
                    [self.nix_store, "--import"],
                    env=self.environment,
                    check=False,
                    stdin=source,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=1800,
                )
        finally:
            import_stream.unlink(missing_ok=True)
        if result.returncode != 0:
            raise RuntimeError(
                f"nix-store rejected {info.store_path}: "
                + result.stderr[-64 * 1024 :].decode(errors="replace")
            )
        imported = [line for line in result.stdout.decode().splitlines() if line]
        if not imported or imported[-1] != info.store_path:
            raise RuntimeError("nix-store import returned another store path")
        if canonical_sha256(info.nar_hash) != observed_hash:
            raise RuntimeError(f"uncompressed NAR differs from narinfo for {info.store_path}")
        return observed_hash

    def _write_nar(
        self,
        transport: pathlib.Path,
        info: NarInfo,
        destination: BinaryIO,
    ) -> str:
        """Writes and hashes exactly the narinfo-declared uncompressed bytes."""

        hashed = hashlib.sha256()
        if info.compression == "none":
            if transport.stat().st_size != info.nar_size:
                raise RuntimeError(f"uncompressed NAR size differs for {info.store_path}")
            with transport.open("rb") as source:
                while block := source.read(8 * 1024 * 1024):
                    hashed.update(block)
                    destination.write(block)
            return "sha256:" + hashed.hexdigest()

        error_path = self.store_root.parent / (
            f"decode-{pathlib.PurePosixPath(info.store_path).name}.log"
        )
        decoded_size = 0
        deadline = time.monotonic() + 1800
        try:
            with error_path.open("xb") as error_output:
                decoder = subprocess.Popen(
                    [self.zstd, "-q", "-d", "-c", str(transport)],
                    stdout=subprocess.PIPE,
                    stderr=error_output,
                )
                if decoder.stdout is None:
                    decoder.kill()
                    decoder.wait()
                    raise RuntimeError("zstd decoder did not expose stdout")
                os.set_blocking(decoder.stdout.fileno(), False)
                selector = selectors.DefaultSelector()
                selector.register(decoder.stdout, selectors.EVENT_READ)
                try:
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise subprocess.TimeoutExpired(decoder.args, 1800)
                        events = selector.select(timeout=min(remaining, 30))
                        if not events:
                            if decoder.poll() is not None:
                                block = decoder.stdout.read()
                                if block:
                                    decoded_size += len(block)
                                    hashed.update(block)
                                    destination.write(block)
                                break
                            continue
                        block = os.read(decoder.stdout.fileno(), 8 * 1024 * 1024)
                        if not block:
                            break
                        decoded_size += len(block)
                        if decoded_size > info.nar_size:
                            raise RuntimeError(
                                f"decoded NAR exceeds NarSize for {info.store_path}"
                            )
                        hashed.update(block)
                        destination.write(block)
                except BaseException:
                    decoder.kill()
                    decoder.wait()
                    raise
                finally:
                    selector.close()
                    decoder.stdout.close()
                try:
                    decoder.wait(timeout=max(0.1, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    decoder.kill()
                    decoder.wait()
                    raise
        finally:
            diagnostics = error_path.read_bytes()[-64 * 1024 :] if error_path.exists() else b""
            error_path.unlink(missing_ok=True)
        if decoder.returncode != 0:
            raise RuntimeError(
                "zstd failed while decoding a qualification NAR: "
                + diagnostics.decode(errors="replace")
            )
        if decoded_size != info.nar_size:
            raise RuntimeError(f"decoded NAR size differs for {info.store_path}")
        return "sha256:" + hashed.hexdigest()

    def _validate_store_graph(self, roots: list[str]) -> None:
        requisites = run(
            [self.nix_store, "--query", "--requisites", *roots],
            environment=self.environment,
        ).stdout.decode().splitlines()
        if set(requisites) != set(self.infos):
            raise RuntimeError("realized Nix closure differs from the signed manifest graph")
        for store_path, info in self.infos.items():
            references = tuple(
                sorted(
                    run(
                        [self.nix_store, "--query", "--references", store_path],
                        environment=self.environment,
                    )
                    .stdout.decode()
                    .splitlines()
                )
            )
            if references != tuple(sorted(info.references)):
                raise RuntimeError(f"Nix references differ for {store_path}")
            realized_hash = run(
                [self.nix_store, "--query", "--hash", store_path],
                environment=self.environment,
            ).stdout.decode().strip()
            if canonical_sha256(realized_hash) != self.imported_nar_hashes[store_path]:
                raise RuntimeError(f"Nix registered another NAR hash for {store_path}")

    def export(self, roots: list[str], destination: pathlib.Path) -> None:
        """Exports the verified closure in guest-importable Nix wire format."""

        requisites = run(
            [self.nix_store, "--query", "--requisites", *roots],
            environment=self.environment,
        ).stdout.decode().splitlines()
        if set(requisites) != set(self.infos):
            raise RuntimeError("isolated store closure changed before export")
        with destination.open("xb") as output:
            result = subprocess.run(
                [self.nix_store, "--export", *requisites],
                env=self.environment,
                check=False,
                stdout=output,
                stderr=subprocess.PIPE,
                timeout=3600,
            )
        if result.returncode != 0:
            raise RuntimeError(
                "could not export imported qualification NARs: "
                + result.stderr[-64 * 1024 :].decode(errors="replace")
            )
        if destination.stat().st_size == 0:
            raise RuntimeError("isolated store produced an empty NAR export")
