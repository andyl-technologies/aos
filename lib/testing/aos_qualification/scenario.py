"""Shared scenario validation, manifest binding, and report-envelope helpers."""

from __future__ import annotations

import datetime
import pathlib
import re
import time
import urllib.parse
from typing import Any, Callable

from .common import digest, run, sha256_file

MANIFEST_OBJECT = "control/release-manifest-envelope"
SCENARIO_REPORT_SCHEMA = "aos.release.qualification-scenario-report/v1"


def utc_timestamp(epoch: float) -> str:
    """Formats a POSIX epoch timestamp as canonical UTC RFC 3339 seconds."""

    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def utc_now() -> tuple[str, int]:
    """Returns a canonical UTC timestamp and matching integer epoch seconds."""

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    return now.isoformat().replace("+00:00", "Z"), int(now.timestamp())


def validate_staging_hub_url(
    staging_hub_url: str,
    registry_name: str,
) -> tuple[str, str]:
    """Validates a bounded HTTPS staging Hub origin and maps registry client name."""

    client_name = (
        "andyl"
        if registry_name == "andyl/main"
        else registry_name.replace("/", "-")
    )
    if not re.fullmatch(r"[A-Za-z0-9_-]+", client_name):
        raise RuntimeError("request registry does not map to a safe client name")

    parsed = urllib.parse.urlsplit(staging_hub_url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise RuntimeError("staging Hub URL is not a bounded HTTPS origin")

    registry_path = urllib.parse.quote(registry_name, safe="/")
    return client_name, staging_hub_url.rstrip("/") + f"/{registry_path}/"


def validate_manifest_binding(
    manifest: dict[str, Any],
    *,
    expected_registry: str,
    expected_release_id: str,
    expected_digest: str,
    label: str,
    verify_payload_digest: bool = False,
) -> dict[str, Any]:
    """Verifies a release manifest envelope matches the expected binding."""

    payload = manifest["payload"]
    if (
        payload["registry"] != expected_registry
        or payload["release_id"] != expected_release_id
        or manifest["payload_digest"] != expected_digest
        or (
            verify_payload_digest
            and digest("aos.release.manifest/v1", payload) != expected_digest
        )
    ):
        raise RuntimeError(label)
    return payload


def index_manifest_artifacts(
    manifest: dict[str, Any],
    *,
    label: str = "release manifest repeats an artifact identity",
) -> dict[str, dict[str, Any]]:
    """Indexes manifest artifacts by ID while rejecting duplicate IDs."""

    entries = manifest["payload"]["artifacts"]
    indexed = {artifact["id"]: artifact for artifact in entries}
    if len(indexed) != len(entries):
        raise RuntimeError(label)
    return indexed


def validate_downloaded_object(
    objects: dict[str, str],
    artifact: dict[str, Any],
    *,
    label: str = "downloaded object",
) -> pathlib.Path:
    """Verifies a downloaded object exists, is a regular file, and matches digest."""

    identity = artifact["id"]
    object_path = objects.get(identity)
    if object_path is None:
        raise RuntimeError(f"{label} {identity} is missing")
    path = pathlib.Path(object_path)
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"{label} {identity} is not a regular file")
    if (
        path.stat().st_size != artifact["size_bytes"]
        or sha256_file(path) != artifact["sha256"]
    ):
        raise RuntimeError(f"{label} differs from {identity}")
    return path


def generate_ed25519_keypair(ssh_keygen: str, key_path: pathlib.Path) -> str:
    """Generates an unencrypted Ed25519 SSH keypair and returns the public key."""

    run([ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key_path)])
    return key_path.with_suffix(".pub").read_text(encoding="ascii").strip()


def build_scenario_report(
    *,
    request: dict[str, Any],
    case: dict[str, Any],
    started_at: str,
    finished_at: str,
    observed_seconds: int,
    checks: dict[str, dict[str, Any]],
    operations: dict[str, Any],
    environment: dict[str, Any],
    case_digest_fn: Callable[[str, Any], str] = digest,
    case_schema: str = "aos.release.qualification-case/v2",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Constructs the canonical qualification scenario report envelope."""

    report: dict[str, Any] = {
        "schema_version": SCENARIO_REPORT_SCHEMA,
        "registry": request["registry"],
        "release_id": request["release_id"],
        "staging_receipt_digest": request["staging_receipt_digest"],
        "manifest_digest": request["manifest_digest"],
        "case_digest": case_digest_fn(case_schema, case),
        "started_at": started_at,
        "finished_at": finished_at,
        "observed_seconds": observed_seconds,
        "checks": checks,
        "operations": operations,
        "environment": environment,
    }
    if extra:
        report.update(extra)
    return report
