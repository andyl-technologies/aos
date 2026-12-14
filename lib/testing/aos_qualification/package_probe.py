"""APM lifecycle execution, confined functional probe runner, and package reporting."""

from __future__ import annotations

import os
import pathlib
import re
import sys
from typing import Any

from .common import (
    decode_strict_json as decode_json,
    run_bytes as run,
    strict_canonical as canonical,
    strict_digest as digest,
    write_strict_canonical as write_canonical,
)
from .nar import NarInfo
from .scenario import (
    build_scenario_report,
    utc_now as timestamp,
)

PROBE_RESULT_SCHEMA = "aos.release.package-functional-result/v1"
MAX_PROBE_RESULT_BYTES = 1024 * 1024


def profile_current() -> pathlib.Path:
    """Returns the active per-user APM profile generation symlink path."""

    return (
        pathlib.Path(os.environ["AOS_PROFILE_ROOT"])
        / "per-user"
        / os.environ["USER"]
        / "current"
    )


def validate_profile_outputs(outputs: dict[str, str], *, present: bool) -> str:
    """Verifies that the primary package output is linked or absent in the APM profile."""

    current = profile_current()
    if not current.is_symlink():
        raise RuntimeError("APM profile lacks its current generation link")
    generation = os.readlink(current)
    if not re.fullmatch(r"gen-[1-9][0-9]*", pathlib.Path(generation).name):
        raise RuntimeError("APM profile current link has an invalid generation")
    for store_path in [outputs["out"]]:
        store_hash = pathlib.Path(store_path).name.split("-", 1)[0]
        rooted = current / "usr" / store_hash
        if rooted.is_symlink() != present:
            state = "present" if present else "absent"
            raise RuntimeError(
                f"package output {store_path} is not {state} in APM profile"
            )
        if present and pathlib.Path(os.path.realpath(rooted)) != pathlib.Path(
            store_path
        ):
            raise RuntimeError("APM profile root resolves to another package output")
    return pathlib.Path(generation).name


def run_probe(
    *,
    root: pathlib.Path,
    label: str,
    package: str,
    platform: str,
    probe: str,
    outputs: dict[str, str],
    closure: dict[str, NarInfo],
) -> dict[str, Any]:
    """Runs the immutable package probe in a confined environment and validates output."""

    work = root / f"probe-{label}"
    work.mkdir()
    report = work / "result.json"
    closure_path = ":".join(
        str(pathlib.Path(store_path) / directory)
        for store_path in sorted(closure)
        for directory in ("bin", "sbin")
        if (pathlib.Path(store_path) / directory).is_dir()
    )
    site_packages = (
        f"lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages"
    )
    closure_python_path = ":".join(
        str(pathlib.Path(store_path) / site_packages)
        for store_path in sorted(closure)
        if (pathlib.Path(store_path) / site_packages).is_dir()
    )
    closure_perl_path = ":".join(
        str(pathlib.Path(store_path) / "lib/perl5")
        for store_path in sorted(closure)
        if (pathlib.Path(store_path) / "lib/perl5").is_dir()
    )
    closure_data_path = ":".join(
        str(pathlib.Path(store_path) / "share")
        for store_path in sorted(closure)
        if (pathlib.Path(store_path) / "share").is_dir()
    )
    closure_include_path = ":".join(
        str(pathlib.Path(store_path) / "include")
        for store_path in sorted(closure)
        if (pathlib.Path(store_path) / "include").is_dir()
    )
    environment = {
        "HOME": str(work / "home"),
        "USER": os.environ["USER"],
        "TMPDIR": str(work / "tmp"),
        "LC_ALL": "C",
        "PATH": closure_path,
        "AOS_QUALIFICATION_PACKAGE": package,
        "AOS_QUALIFICATION_PLATFORM": platform,
        "AOS_QUALIFICATION_PACKAGE_OUTPUTS": canonical(outputs).decode(),
        "AOS_QUALIFICATION_PACKAGE_CLOSURE": canonical(sorted(closure)).decode(),
        "AOS_QUALIFICATION_PACKAGE_PROFILE": str(profile_current()),
        "AOS_QUALIFICATION_PROBE_REPORT": str(report),
        "AOS_QUALIFICATION_PROBE_WORK": str(work),
        "AOS_QUALIFICATION_PYTHON": os.environ["AOS_QUALIFICATION_PYTHON"],
        "AOS_QUALIFICATION_NIX_STORE": os.environ["AOS_QUALIFICATION_NIX_STORE"],
    }
    for name in ("BASH", "CC", "CXX", "PERL", "RUSTC"):
        variable = f"AOS_QUALIFICATION_{name}"
        executable = os.environ.get(variable)
        if executable:
            environment[variable] = executable
    if closure_python_path:
        environment["PYTHONPATH"] = closure_python_path
    if closure_perl_path:
        environment["PERL5LIB"] = closure_perl_path
    if closure_data_path:
        environment["XDG_DATA_DIRS"] = closure_data_path
    if closure_include_path:
        environment["C_INCLUDE_PATH"] = closure_include_path
        environment["CPLUS_INCLUDE_PATH"] = closure_include_path
    pathlib.Path(environment["HOME"]).mkdir()
    pathlib.Path(environment["TMPDIR"]).mkdir()
    run([probe], environment=environment, cwd=work)
    if report.is_symlink() or not report.is_file():
        raise RuntimeError("functional probe did not write its regular result file")
    raw = report.read_bytes()
    if len(raw) > MAX_PROBE_RESULT_BYTES:
        raise RuntimeError("functional probe result exceeds its size bound")
    result = decode_json(raw, "functional probe result")
    if raw != canonical(result) + b"\n":
        raise RuntimeError("functional probe result is not canonical JSON")
    if (
        set(result)
        != {
            "schema_version",
            "package",
            "platform",
            "primary",
            "bad_input",
        }
        or result.get("schema_version") != PROBE_RESULT_SCHEMA
        or result.get("package") != package
        or result.get("platform") != platform
    ):
        raise RuntimeError("functional probe result has another identity")
    for result_name in ("primary", "bad_input"):
        observation = result.get(result_name)
        if not isinstance(observation, dict) or set(observation) != {
            "input",
            "operation",
            "expected",
            "observed",
        }:
            raise RuntimeError(f"functional probe lacks its {result_name} observation")
        if any(
            not isinstance(value, str) or not value.strip()
            for value in observation.values()
        ):
            raise RuntimeError(f"functional probe has an empty {result_name} field")
    return result


def exercise_apm(
    *,
    root: pathlib.Path,
    apm: str,
    staging_url: str,
    client_name: str,
    version: str,
    trust_keys: list[str],
    package: str,
    platform: str,
    probe: str,
    outputs: dict[str, str],
    closure: dict[str, NarInfo],
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """Installs, changes, removes, and recovers the exact package via APM."""

    common_environment = os.environ.copy()
    add = [
        apm,
        "registry",
        "add",
        staging_url,
        "--name",
        client_name,
        "--priority",
        "1000",
        "--tag",
        version,
    ]
    for key in trust_keys:
        add.extend(["--trust-key", key])
    run(add, environment=common_environment)

    run(
        [apm, "install", package, "--registry", client_name, "--yes"],
        environment=common_environment,
    )
    validate_profile_outputs(outputs, present=True)
    first_probe = run_probe(
        root=root,
        label="installed",
        package=package,
        platform=platform,
        probe=probe,
        outputs=outputs,
        closure=closure,
    )
    run([apm, "verify", package], environment=common_environment)

    run([apm, "reinstall", package, "--yes"], environment=common_environment)
    validate_profile_outputs(outputs, present=True)
    run([apm, "verify", package], environment=common_environment)

    run([apm, "remove", package, "--yes"], environment=common_environment)
    validate_profile_outputs(outputs, present=False)
    run([apm, "rollback"], environment=common_environment)
    recovered_generation = validate_profile_outputs(outputs, present=True)
    run([apm, "verify", package], environment=common_environment)
    recovered_probe = run_probe(
        root=root,
        label="recovered",
        package=package,
        platform=platform,
        probe=probe,
        outputs=outputs,
        closure=closure,
    )

    return recovered_generation, first_probe, recovered_probe


def write_package_report(
    *,
    report_path: pathlib.Path,
    request: dict[str, Any],
    case: dict[str, Any],
    started_at: str,
    started_seconds: int,
    platform: str,
    expected_checks: list[str],
    uname: str,
    nix_store: str,
    apm: str,
    probe: str,
    package: str,
    version: str,
    outputs: dict[str, str],
    closure: dict[str, NarInfo],
    objects: dict[str, str],
    imported_nar_hashes: dict[str, str],
    recovered_generation: str,
    probe_result: dict[str, Any],
) -> None:
    """Writes the canonical package scenario report after all checks finish."""

    finished_at, finished_seconds = timestamp()
    machine = run([uname, "-m"]).stdout.decode().strip()
    kernel = run([uname, "-sr"]).stdout.decode().strip()
    nix_version = run([nix_store, "--version"]).stdout.decode().strip()
    apm_version = (
        run([apm, "--version"], environment=os.environ.copy()).stdout.decode().strip()
    )
    environment = {
        "schema_version": "aos.release.package-environment/v1",
        "platform": platform,
        "machine": machine,
        "kernel": kernel,
        "nix_store": nix_version,
        "apm": apm_version,
        "probe": probe,
        "outputs": outputs,
        "closure_store_paths": sorted(closure),
    }
    checks = {
        "anonymous-download": {
            "passed": True,
            "detail": (
                f"Rehashed {len(objects)} exact objects downloaded once with "
                "anonymous HTTPS status 200."
            ),
        },
        "closure-verification": {
            "passed": True,
            "detail": (
                f"Imported and rehashed {len(closure)} signed NAR closure members; "
                "Nix reported the same realized closure."
            ),
        },
        "functional-behavior": {
            "passed": True,
            "detail": (
                "The reviewed package-specific primary and bad-input operations passed "
                "after install and generation recovery."
            ),
        },
        "dependency-obligations": {
            "passed": True,
            "detail": (
                "Every direct and transitive Nix reference matched signed Contains edges "
                "and narinfo metadata."
            ),
        },
        "permissions-and-confinement": {
            "passed": True,
            "detail": (
                "Subject outputs had no group/world-writable paths and the probe received "
                "only subject-closure PATH entries plus named AOS harness tools."
            ),
        },
    }
    if list(checks) != expected_checks:
        raise RuntimeError("package evidence differs from the evaluated check contract")
    operations = {
        "anonymous_objects": len(objects),
        "imported_nars": len(closure),
        "package_installs": 1,
        "package_changes": 1,
        "package_removals": 1,
        "generation_recoveries": 1,
        "functional_probe_runs": 2,
    }
    report = build_scenario_report(
        request=request,
        case=case,
        started_at=started_at,
        finished_at=finished_at,
        observed_seconds=max(0, finished_seconds - started_seconds),
        checks=checks,
        operations=operations,
        environment=environment,
        case_digest_fn=digest,
        case_schema=case["schema_version"],
        extra={
            "package": {
                "name": package,
                "version": version,
                "role": case["package_role"],
                "outputs": outputs,
                "recovered_generation": recovered_generation,
                "functional_probe": probe_result,
                "nar_hashes": imported_nar_hashes,
            },
        },
    )
    write_canonical(report_path, report)
