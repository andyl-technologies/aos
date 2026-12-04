#!/usr/bin/env python3
"""Validate pinned dependency advisory inputs and their dispositions."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any


HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ATTRSET_BLOCK_RE = re.compile(r"\{([^{}]*)\}")
NIX_IDENTITY_RE = re.compile(r'\bidentity\s*=\s*"([^"]+)"\s*;')
NIX_FILE_RE = re.compile(r"\bfile\s*=\s*(\./[^\s;]+)\s*;")
NIX_SHA256_RE = re.compile(r'\bsha256\s*=\s*"([^"]+)"\s*;')


class GateError(ValueError):
    """Reports an invalid or rejected advisory-gate input."""


@dataclass(frozen=True)
class Coordinate:
    """Identifies one exact component version."""

    name: str
    version: str

    @property
    def text(self) -> str:
        return f"{self.name}@{self.version}"


def load_json(path: Path) -> dict[str, Any]:
    """Loads a JSON object from ``path``.

    Raises:
        GateError: The file is not a JSON object.
    """

    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise GateError(f"cannot read {path}: {error}") from error

    if not isinstance(value, dict):
        raise GateError(f"{path} must contain a JSON object")
    return value


def require_string(value: dict[str, Any], field: str, context: str) -> str:
    """Returns a required non-empty string field."""

    item = value.get(field)
    if not isinstance(item, str) or not item.strip():
        raise GateError(f"{context}.{field} must be a non-empty string")
    return item


def parse_date(value: str, context: str) -> dt.date:
    """Parses an ISO calendar date."""

    try:
        return dt.date.fromisoformat(value)
    except ValueError as error:
        raise GateError(f"{context} must be an ISO date: {value!r}") from error


def lock_packages(path: Path) -> set[Coordinate]:
    """Returns exact package coordinates from one Cargo lockfile."""

    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise GateError(f"cannot read Cargo lockfile {path}: {error}") from error

    packages = document.get("package")
    if not isinstance(packages, list):
        raise GateError(f"{path} has no package array")

    coordinates: set[Coordinate] = set()
    for index, package in enumerate(packages):
        if not isinstance(package, dict):
            raise GateError(f"{path} package {index} must be a table")
        coordinates.add(
            Coordinate(
                require_string(package, "name", f"{path} package {index}"),
                require_string(package, "version", f"{path} package {index}"),
            )
        )
    return coordinates


def resolve_repo_relative_path(repository: Path, relative: str, context: str) -> Path:
    """Resolves a repository-relative path and rejects traversal outside the repo."""

    candidate = Path(relative)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise GateError(f"{context} must be a normalized repository-relative path: {relative!r}")
    resolved = (repository / candidate).resolve()
    try:
        resolved.relative_to(repository)
    except ValueError as error:
        raise GateError(f"{context} escapes repository root: {relative!r}") from error
    return resolved


def parse_nix_backports(source_path: Path, repository: Path) -> dict[str, tuple[Path, str | None]]:
    """Extracts declared backport patch files and hashes from a Nix recipe."""

    try:
        source = source_path.read_text(encoding="utf-8")
    except OSError as error:
        raise GateError(f"cannot read {source_path}: {error}") from error

    backports: dict[str, tuple[Path, str | None]] = {}
    for block in ATTRSET_BLOCK_RE.findall(source):
        identity_match = NIX_IDENTITY_RE.search(block)
        file_match = NIX_FILE_RE.search(block)
        if identity_match is None or file_match is None:
            continue

        identity = identity_match.group(1)
        raw_file = file_match.group(1)
        resolved = (source_path.parent / raw_file).resolve()
        try:
            resolved.relative_to(repository)
        except ValueError as error:
            raise GateError(
                f"{source_path} backport {identity} escapes repository root: {raw_file!r}"
            ) from error

        sha256_match = NIX_SHA256_RE.search(block)
        recipe_sha256 = sha256_match.group(1) if sha256_match is not None else None
        backports[identity] = (resolved, recipe_sha256)

    return backports


def verify_component_patches(
    repository: Path,
    component: dict[str, Any],
    name: str,
    recipe_path: Path | None,
) -> None:
    """Verifies every declared native backport patch file exists and matches its SHA-256."""

    if "patches" not in component:
        return

    patches = component["patches"]
    if not isinstance(patches, list):
        raise GateError(f"native component {name}.patches must be an array")

    recipe_backports = (
        parse_nix_backports(recipe_path, repository) if recipe_path is not None else {}
    )
    seen_identities: set[str] = set()

    for index, patch in enumerate(patches):
        if not isinstance(patch, dict):
            raise GateError(f"native component {name} patch {index} must be an object")

        identity = require_string(patch, "identity", f"native component {name} patch {index}")
        if identity in seen_identities:
            raise GateError(f"duplicate patch identity {identity!r} in native component {name}")
        seen_identities.add(identity)

        expected_sha256 = require_string(
            patch, "sha256", f"native component {name} patch {identity}"
        )
        if not HEX_SHA256_RE.match(expected_sha256):
            raise GateError(
                f"native component {name} patch {identity} sha256 must be 64 lowercase hex digits"
            )

        declared_path = patch.get("path")
        recipe_entry = recipe_backports.get(identity)

        if declared_path is not None:
            if not isinstance(declared_path, str) or not declared_path.strip():
                raise GateError(
                    f"native component {name} patch {identity}.path must be a non-empty string"
                )
            patch_file = resolve_repo_relative_path(
                repository,
                declared_path,
                f"native component {name} patch {identity}.path",
            )
            if recipe_entry is not None:
                recipe_file, recipe_sha256 = recipe_entry
                if recipe_file != patch_file:
                    raise GateError(
                        f"native component {name} patch {identity} path {declared_path!r} "
                        f"disagrees with recipe backport file {recipe_file}"
                    )
                if recipe_sha256 is not None and recipe_sha256 != expected_sha256:
                    raise GateError(
                        f"native component {name} patch {identity} sha256 disagrees with recipe"
                    )
        elif recipe_entry is not None:
            patch_file, recipe_sha256 = recipe_entry
            if recipe_sha256 is not None and recipe_sha256 != expected_sha256:
                raise GateError(
                    f"native component {name} patch {identity} sha256 disagrees with recipe"
                )
        else:
            raise GateError(
                f"native component {name} patch {identity} cannot be resolved to a patch file"
            )

        if not patch_file.is_file():
            raise GateError(
                f"native component {name} patch {identity} file is missing: {patch_file}"
            )

        try:
            observed_sha256 = hashlib.sha256(patch_file.read_bytes()).hexdigest()
        except OSError as error:
            raise GateError(
                f"cannot read patch file for native component {name} ({identity}): {error}"
            ) from error

        if observed_sha256 != expected_sha256:
            raise GateError(
                f"native component {name} patch {identity} sha256 mismatch: "
                f"expected {expected_sha256}, found {observed_sha256}"
            )


def nix_literal_version(repository: Path, component: dict[str, Any]) -> tuple[str, Path]:
    """Reads one deliberately selected version assignment from a Nix recipe."""

    relative_path = require_string(component, "path", "native component")
    field = require_string(component, "field", f"native component {relative_path}")
    source_path = resolve_repo_relative_path(
        repository, relative_path, f"native component {relative_path}.path"
    )
    try:
        source = source_path.read_text(encoding="utf-8")
    except OSError as error:
        raise GateError(f"cannot read {source_path}: {error}") from error

    pattern = re.compile(rf"^\s*{re.escape(field)}\s*=\s*\"([^\"]+)\";", re.MULTILINE)
    matches = pattern.findall(source)
    occurrence = component.get("occurrence", 1)
    if isinstance(occurrence, bool) or not isinstance(occurrence, int) or occurrence < 1:
        raise GateError(f"native component {relative_path}.occurrence must be positive")
    if len(matches) < occurrence:
        raise GateError(
            f"{source_path} has no {field!r} string assignment at occurrence {occurrence}"
        )
    return matches[occurrence - 1], source_path


def native_coordinates(
    repository: Path,
    inventory: dict[str, Any],
    cargo_locks: dict[str, set[Coordinate]],
) -> set[Coordinate]:
    """Validates native component provenance and returns its exact coordinates."""

    if inventory.get("schema") != "aos.native-advisory-inventory/v1":
        raise GateError("unsupported native inventory schema")
    components = inventory.get("components")
    if not isinstance(components, list) or not components:
        raise GateError("native inventory must contain components")

    result: set[Coordinate] = set()
    for index, component in enumerate(components):
        if not isinstance(component, dict):
            raise GateError(f"native component {index} must be an object")
        name = require_string(component, "name", f"native component {index}")
        expected_version = require_string(component, "version", f"native component {name}")
        kind = require_string(component, "kind", f"native component {name}")

        recipe_path: Path | None = None
        if kind == "nix-literal":
            observed_version, recipe_path = nix_literal_version(repository, component)
        elif kind == "cargo-package":
            lock = require_string(component, "lock", f"native component {name}")
            package = require_string(component, "package", f"native component {name}")
            package_version = require_string(
                component, "package_version", f"native component {name}"
            )
            if lock not in cargo_locks:
                raise GateError(f"native component {name} names unknown lockfile {lock}")
            if Coordinate(package, package_version) not in cargo_locks[lock]:
                raise GateError(
                    f"native component {name} source package drifted from "
                    f"{package}@{package_version} in {lock}"
                )
            observed_version = expected_version
        else:
            raise GateError(f"native component {name} has unknown kind {kind!r}")

        if observed_version != expected_version:
            raise GateError(
                f"native component {name} expected {expected_version}, found {observed_version}"
            )

        verify_component_patches(repository, component, name, recipe_path)

        coordinate = Coordinate(name, expected_version)
        if coordinate in result:
            raise GateError(f"duplicate native component {coordinate.text}")
        result.add(coordinate)

    return result


def rustsec_findings(reports: list[Path]) -> set[tuple[str, str]]:
    """Returns exact findings emitted by cargo-deny JSON reports."""

    result: set[tuple[str, str]] = set()
    for report in reports:
        try:
            lines = report.read_text(encoding="utf-8").splitlines()
        except OSError as error:
            raise GateError(f"cannot read cargo-deny report {report}: {error}") from error
        for line_number, line in enumerate(lines, 1):
            try:
                diagnostic = json.loads(line)
            except json.JSONDecodeError as error:
                raise GateError(
                    f"{report}:{line_number} is not a cargo-deny JSON diagnostic"
                ) from error
            if not isinstance(diagnostic, dict):
                raise GateError(f"{report}:{line_number} is not a JSON object")
            if diagnostic.get("type") == "log":
                fields = diagnostic.get("fields")
                if isinstance(fields, dict) and fields.get("level") == "ERROR":
                    message = fields.get("message", "cargo-deny failed")
                    raise GateError(f"{report}:{line_number}: {message}")
                continue
            if diagnostic.get("type") != "diagnostic":
                continue
            fields = diagnostic.get("fields")
            if not isinstance(fields, dict):
                raise GateError(f"{report}:{line_number} has invalid diagnostic fields")
            code = fields.get("code")
            if code not in {"vulnerability", "unsound", "notice"}:
                if fields.get("severity") == "error":
                    message = fields.get("message", "cargo-deny failed")
                    raise GateError(
                        f"{report}:{line_number}: cargo-deny {code}: {message}"
                    )
                continue
            advisory = fields.get("advisory")
            graphs = fields.get("graphs")
            if not isinstance(advisory, dict) or not isinstance(graphs, list):
                raise GateError(f"{report}:{line_number} has incomplete advisory fields")
            advisory_id = require_string(
                advisory, "id", f"{report}:{line_number} advisory"
            )
            if not graphs:
                raise GateError(f"{report}:{line_number} advisory has no package graph")
            for graph in graphs:
                if not isinstance(graph, dict) or not isinstance(graph.get("Krate"), dict):
                    raise GateError(f"{report}:{line_number} has invalid package graph")
                package = graph["Krate"]
                name = require_string(package, "name", f"{report}:{line_number} package")
                version = require_string(
                    package, "version", f"{report}:{line_number} package"
                )
                result.add((advisory_id, Coordinate(name, version).text))
    return result


def active_exceptions(
    policy: dict[str, Any],
    today: dt.date | None,
    snapshot_date: dt.date,
) -> set[tuple[str, str]]:
    """Validates disposition metadata and returns active advisory coordinates.

    When ``today`` is provided, checks live wall-clock expiry and the 90-day
    ceiling against ``today``. When ``today`` is omitted (hermetic mode),
    validates deterministic bounds relative to ``snapshot_date`` instead.
    """

    if policy.get("schema") != "aos.advisory-exceptions/v1":
        raise GateError("unsupported advisory exceptions schema")
    exceptions = policy.get("exceptions")
    if not isinstance(exceptions, list):
        raise GateError("advisory exceptions must be an array")

    result: set[tuple[str, str]] = set()
    for index, item in enumerate(exceptions):
        if not isinstance(item, dict):
            raise GateError(f"advisory exception {index} must be an object")
        advisory_id = require_string(item, "id", f"advisory exception {index}")
        component = require_string(item, "component", f"advisory exception {advisory_id}")
        require_string(item, "owner", f"advisory exception {advisory_id}")
        require_string(item, "reason", f"advisory exception {advisory_id}")
        require_string(item, "remediation", f"advisory exception {advisory_id}")
        expiry = parse_date(
            require_string(item, "expires_on", f"advisory exception {advisory_id}"),
            f"advisory exception {advisory_id}.expires_on",
        )
        if today is not None:
            if expiry < today:
                raise GateError(
                    f"advisory exception {advisory_id} for {component} expired {expiry}"
                )
            if (expiry - today).days > 90:
                raise GateError(
                    f"advisory exception {advisory_id} for {component} exceeds 90 days"
                )
        else:
            if expiry < snapshot_date:
                raise GateError(
                    f"advisory exception {advisory_id} for {component} expired {expiry} "
                    f"before snapshot date {snapshot_date}"
                )
            if (expiry - snapshot_date).days > 90:
                raise GateError(
                    f"advisory exception {advisory_id} for {component} exceeds 90 days "
                    f"from snapshot date {snapshot_date}"
                )
        pair = (advisory_id, component)
        if pair in result:
            raise GateError(f"duplicate advisory exception {advisory_id} for {component}")
        result.add(pair)
    return result


def snapshot_findings(
    snapshot: dict[str, Any], today: dt.date | None, native: set[Coordinate]
) -> tuple[dt.date, set[tuple[str, str]]]:
    """Validates snapshot structure (and freshness when ``today`` is given).

    Returns ``(generated_on, applicable_native_findings)``.
    """

    if snapshot.get("schema") != "aos.advisory-snapshot/v1":
        raise GateError("unsupported advisory snapshot schema")
    generated = parse_date(
        require_string(snapshot, "generated_on", "advisory snapshot"),
        "advisory snapshot.generated_on",
    )
    maximum_age = snapshot.get("maximum_age_days")
    if isinstance(maximum_age, bool) or not isinstance(maximum_age, int) or maximum_age < 1:
        raise GateError("advisory snapshot.maximum_age_days must be positive")
    if today is not None:
        age = (today - generated).days
        if age < 0:
            raise GateError("advisory snapshot is dated in the future")
        if age > maximum_age:
            raise GateError(
                f"advisory snapshot is {age} days old; maximum is {maximum_age} days"
            )
    require_string(snapshot, "rustsec_revision", "advisory snapshot")

    findings = snapshot.get("native_findings")
    if not isinstance(findings, list):
        raise GateError("advisory snapshot.native_findings must be an array")
    result: set[tuple[str, str]] = set()
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise GateError(f"native finding {index} must be an object")
        advisory_id = require_string(finding, "id", f"native finding {index}")
        component = require_string(finding, "component", f"native finding {advisory_id}")
        fixed_version = require_string(
            finding, "fixed_version", f"native finding {advisory_id}"
        )
        require_string(finding, "source", f"native finding {advisory_id}")
        if "@" not in component:
            raise GateError(f"native finding {advisory_id} must use an exact coordinate")
        name, version = component.rsplit("@", 1)
        coordinate = Coordinate(name, version)
        if coordinate not in native:
            continue
        if fixed_version == version:
            raise GateError(f"native finding {advisory_id} does not advance {component}")
        pair = (advisory_id, component)
        if pair in result:
            raise GateError(f"duplicate native finding {advisory_id} for {component}")
        result.add(pair)
    return generated, result


def validate(args: argparse.Namespace) -> None:
    """Validates the complete pinned gate input set.

    Raises:
        GateError: Any input is stale, inconsistent, expired, or undisposed.
    """

    repository = args.repository.resolve()
    hermetic = bool(getattr(args, "hermetic", False))
    raw_today = getattr(args, "today", None)
    if hermetic and raw_today is not None:
        raise GateError("--today cannot be combined with --hermetic")
    if not hermetic and raw_today is None:
        raise GateError("specify either --today YYYY-MM-DD or --hermetic")

    today: dt.date | None = (
        None if hermetic else parse_date(raw_today, "--today")
    )
    cargo_locks: dict[str, set[Coordinate]] = {}
    for relative in args.lock:
        path = resolve_repo_relative_path(repository, relative, "--lock")
        cargo_locks[str(path.relative_to(repository))] = lock_packages(path)
    native = native_coordinates(
        repository, load_json(args.native_inventory), cargo_locks
    )
    snapshot = load_json(args.snapshot)
    generated_date, findings = snapshot_findings(snapshot, today, native)
    exceptions = active_exceptions(load_json(args.exceptions), today, generated_date)
    cargo_findings = rustsec_findings(args.cargo_report)

    undisposed = (findings | cargo_findings) - exceptions
    if undisposed:
        raise GateError(
            "findings lack active dispositions: "
            + ", ".join(f"{item[0]} for {item[1]}" for item in sorted(undisposed))
        )

    recognized = cargo_findings | findings
    unused = exceptions - recognized
    if unused:
        raise GateError(
            "dispositions do not match a current finding: "
            + ", ".join(f"{item[0]} for {item[1]}" for item in sorted(unused))
        )


def parser() -> argparse.ArgumentParser:
    """Builds the command-line parser."""

    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("--repository", type=Path, required=True)
    value.add_argument("--snapshot", type=Path, required=True)
    value.add_argument("--exceptions", type=Path, required=True)
    value.add_argument("--native-inventory", type=Path, required=True)
    value.add_argument("--cargo-report", type=Path, action="append", required=True)
    value.add_argument("--lock", action="append", required=True)
    value.add_argument(
        "--today",
        default=None,
        help="ISO calendar date (YYYY-MM-DD) for live snapshot freshness and exception expiry enforcement",
    )
    value.add_argument(
        "--hermetic",
        action="store_true",
        default=False,
        help="Validate deterministically without wall-clock freshness enforcement",
    )
    return value


def main() -> int:
    """Runs the gate and reports a concise failure."""

    try:
        validate(parser().parse_args())
    except GateError as error:
        print(f"advisory gate: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
