"""Runs one native published-package qualification scenario.

The coordinator has already authenticated the release and downloaded the exact
public object graph. This program independently checks those bytes, imports the
signed NAR closure, exercises the user-facing APM lifecycle in private state,
and runs the package's immutable functional probe after installation and after
generation recovery. A report is written only after every operation succeeds.
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import re
import sys
from typing import Any

_SUPPORT_ROOT = pathlib.Path(__file__).resolve().parent
if (_SUPPORT_ROOT / "aos_qualification").is_dir() and str(_SUPPORT_ROOT) not in sys.path:
    sys.path.insert(0, str(_SUPPORT_ROOT))

from aos_qualification.common import (
    read_strict_json as read_json,
    strict_digest as digest,
)
from aos_qualification.nar import (
    NarInfo,
    one,
    resolve_nar_closure,
)
from aos_qualification.package_closure import (
    import_closure as import_nar_closure,
    validate_permissions as validate_output_permissions,
    validate_store_graph as validate_realized_store_graph,
)
from aos_qualification.package_probe import (
    MAX_PROBE_RESULT_BYTES,
    PROBE_RESULT_SCHEMA,
    exercise_apm as run_apm_lifecycle,
    write_package_report,
)
from aos_qualification.scenario import (
    MANIFEST_OBJECT,
    index_manifest_artifacts,
    utc_now as timestamp,
    validate_staging_hub_url,
)

ROOT = pathlib.Path.cwd()
REQUEST = ROOT / "request.json"
OBJECTS = ROOT / "objects.json"
REPORT = ROOT / "scenario-report.json"

PLATFORM = os.environ["AOS_QUALIFICATION_PLATFORM"]
EXPECTED_CHECKS = json.loads(os.environ["AOS_QUALIFICATION_CHECKS"])
PROBES = pathlib.Path(os.environ["AOS_QUALIFICATION_PROBES"])
TRUST_KEYS = json.loads(os.environ["AOS_QUALIFICATION_TRUST_KEYS"])
STAGING_HUB_URL = os.environ["AOS_QUALIFICATION_STAGING_HUB_URL"]
APM = os.environ["AOS_QUALIFICATION_APM"]
NIX_STORE = os.environ["AOS_QUALIFICATION_NIX_STORE"]
ZSTD = os.environ["AOS_QUALIFICATION_ZSTD"]
UNAME = os.environ["AOS_QUALIFICATION_UNAME"]
BOUND_IMAGE_VARIANT = os.environ.get("AOS_QUALIFICATION_BOUND_IMAGE_VARIANT")
BOUND_SUBJECT_BINDER = os.environ.get("AOS_QUALIFICATION_SUBJECT_BINDER")
BOUND_SUBJECT_BINDER_ARGUMENTS = json.loads(
    os.environ.get("AOS_QUALIFICATION_SUBJECT_BINDER_ARGUMENTS", "{}")
)

PACKAGE_CASE = re.compile(
    r"^package-function/(?P<package>[A-Za-z0-9_.+@-]+)/"
    r"(?P<platform>x86_64-linux|aarch64-linux|x86_64-darwin|aarch64-darwin)$"
)
PROBE_REGISTRY_SCHEMA = "aos.release.package-probes/v1"


def load_subject_binder(path: str):
    """Loads the package-specific subject binder named by the scenario."""

    spec = importlib.util.spec_from_file_location(
        "aos_qualification_subject_binder", path
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load package subject binder {path}")

    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class PackageScenario:
    """Owns validation, import, package lifecycle, and report construction."""

    def __init__(self) -> None:
        self.request = read_json(REQUEST)
        self.case = self.request["qualification_case"]
        self.objects: dict[str, str] = read_json(OBJECTS)
        self.manifest = read_json(pathlib.Path(self.objects[MANIFEST_OBJECT]))
        self.artifacts = index_manifest_artifacts(self.manifest)
        probe_registry = read_json(PROBES)
        if probe_registry.get("schema_version") != PROBE_REGISTRY_SCHEMA:
            raise RuntimeError("package probe registry has an unsupported schema")
        probes = probe_registry.get("packages")
        if (
            not isinstance(probes, dict)
            or any(
                not isinstance(name, str)
                or re.fullmatch(r"[A-Za-z0-9_.+@-]+", name) is None
                or not isinstance(path, str)
                for name, path in probes.items()
            )
        ):
            raise RuntimeError("package probe registry has invalid entries")
        self.probes: dict[str, str] = probes
        self.package = ""
        self.version = ""
        self.client_name = ""
        self.staging_url = ""
        self.probe = ""
        self.outputs: dict[str, str] = {}
        self.package_artifact_ids: list[str] = []
        self.closure: dict[str, NarInfo] = {}
        self.closure_artifacts: dict[str, str] = {}
        self.imported_nar_hashes: dict[str, str] = {}
        self.started_at = ""
        self.started_seconds = 0

    def execute(self) -> None:
        """Runs the complete scenario and writes its canonical report."""

        self.validate_inputs()
        self.started_at, self.started_seconds = timestamp()
        self.resolve_closure()
        self.import_closure()
        self.validate_store_graph()
        self.validate_permissions()

        recovered_generation, first_probe, recovered_probe = self.exercise_apm()
        if first_probe != recovered_probe:
            raise RuntimeError("functional result changed after generation recovery")

        self.write_report(recovered_generation, first_probe)

    def validate_inputs(self) -> None:
        """Binds the request, case, release manifest, and immutable probe."""

        if self.request["platform"] != PLATFORM:
            raise RuntimeError("request platform differs from native executor")
        native = os.uname()
        architecture = {"arm64": "aarch64"}.get(native.machine, native.machine)
        native_platform = f"{architecture}-{native.sysname.lower()}"
        if native_platform != PLATFORM:
            raise RuntimeError(
                f"native machine platform {native_platform!r} differs from "
                f"the configured executor platform {PLATFORM!r}"
            )

        match = PACKAGE_CASE.fullmatch(self.case["id"])
        if match is None or match.group("platform") != PLATFORM:
            raise RuntimeError("scenario received an invalid package case identity")
        self.package = match.group("package")
        if (
            self.case.get("schema_version")
            != "aos.release.qualification-case/v2"
            or self.case["requirement_id"] != "package-function"
            or self.case["phase"] != "staging"
            or self.case["platform"] != PLATFORM
            or self.case.get("target") is not None
            or self.case.get("claim") is not None
            or self.case["checks"] != EXPECTED_CHECKS
        ):
            raise RuntimeError("package case differs from the implemented program")
        if self.case.get("package_role") not in {
            "general-catalog",
            "qualified-workload",
            "system-integrity",
        }:
            raise RuntimeError("package case lacks a supported effective role")

        payload = self.manifest["payload"]
        if (
            payload["registry"] != self.request["registry"]
            or payload["release_id"] != self.request["release_id"]
            or self.manifest["payload_digest"] != self.request["manifest_digest"]
            or digest("aos.release.manifest/v1", payload)
            != self.request["manifest_digest"]
        ):
            raise RuntimeError("release manifest differs from the exact request")
        self.version = payload["version"]

        package = one(
            [entry for entry in payload["packages"] if entry["name"] == self.package],
            "package manifest entry",
        )
        cell = one(
            [
                entry
                for entry in package["platforms"]
                if entry["platform"] == PLATFORM
            ],
            "package platform cell",
        )
        decision = cell["decision"]
        if decision.get("state") != "artifact":
            raise RuntimeError("package case refers to a non-artifact platform cell")
        artifact_ids = decision["artifact"]["artifact_ids"]
        self.package_artifact_ids = list(artifact_ids)
        expected_subjects = list(artifact_ids)
        if BOUND_SUBJECT_BINDER is not None:
            binder = load_subject_binder(BOUND_SUBJECT_BINDER)
            expected_subjects = binder.bind_subjects(
                payload,
                PLATFORM,
                self.package,
                BOUND_IMAGE_VARIANT,
                BOUND_SUBJECT_BINDER_ARGUMENTS,
            )
            if not isinstance(expected_subjects, list) or not all(
                isinstance(subject, str) for subject in expected_subjects
            ):
                raise RuntimeError("package subject binder returned invalid subjects")
        elif BOUND_IMAGE_VARIANT is not None:
            image = one(
                [
                    entry
                    for entry in payload["images"]
                    if entry["system_variant"] == BOUND_IMAGE_VARIANT
                ],
                "bound image manifest entry",
            )
            image_cell = one(
                [entry for entry in image["platforms"] if entry["platform"] == PLATFORM],
                "bound image platform cell",
            )
            image_decision = image_cell["decision"]
            if image_decision.get("state") != "artifact":
                raise RuntimeError("bound image case refers to a non-artifact platform cell")
            expected_subjects.extend(image_decision["artifact"]["artifact_ids"])
        expected_subjects = sorted(set(expected_subjects))
        if expected_subjects != self.case["subjects"]:
            raise RuntimeError("package cell artifacts differ from the exact case subjects")

        for artifact_id in artifact_ids:
            artifact = self.artifacts.get(artifact_id)
            if (
                artifact is None
                or artifact["kind"] != "package-nar"
                or artifact["platform"] != PLATFORM
                or artifact.get("store_path") is None
                or artifact.get("output") is None
            ):
                raise RuntimeError("package subject lacks its exact Nix output identity")
            output_name = artifact_id.rsplit("/", 1)[-1]
            if output_name in self.outputs:
                raise RuntimeError("package case repeats a named Nix output")
            self.outputs[output_name] = artifact["store_path"]
        if "out" not in self.outputs:
            raise RuntimeError("package case has no primary out output")

        self.probe = self.probes.get(self.package, "")
        if not self.probe:
            raise RuntimeError(
                f"package {self.package!r} has no reviewed functional probe"
            )
        probe_path = pathlib.Path(self.probe)
        if (
            not self.probe.startswith("/nix/store/")
            or not probe_path.is_file()
            or not os.access(probe_path, os.X_OK)
        ):
            raise RuntimeError("package has no immutable executable functional probe")

        self.client_name, self.staging_url = validate_staging_hub_url(
            STAGING_HUB_URL, self.request["registry"]
        )
        expected_prefix = self.client_name + ":Ed25519:"
        if not TRUST_KEYS or any(
            not isinstance(key, str) or not key.startswith(expected_prefix)
            for key in TRUST_KEYS
        ):
            raise RuntimeError("qualification trust keys belong to another registry")

    def resolve_closure(self) -> None:
        """Resolves signed NAR identities and their exact Contains graph."""

        self.closure, self.closure_artifacts = resolve_nar_closure(
            self.artifacts,
            self.objects,
            self.package_artifact_ids,
            require_nar_size=False,
            allow_self_reference=False,
        )

    def import_closure(self) -> None:
        """Imports the exact downloaded NAR graph in dependency order."""

        self.imported_nar_hashes = import_nar_closure(
            self.outputs,
            self.closure,
            self.closure_artifacts,
            self.artifacts,
            self.objects,
            nix_store=NIX_STORE,
            zstd=ZSTD,
        )

    def validate_store_graph(self) -> None:
        """Compares Nix's realized references with the signed NAR graph."""

        validate_realized_store_graph(
            self.outputs,
            self.closure,
            nix_store=NIX_STORE,
        )

    def validate_permissions(self) -> None:
        """Rejects writable regular files or directories in subject outputs."""

        validate_output_permissions(self.outputs)

    def exercise_apm(self) -> tuple[str, dict[str, Any], dict[str, Any]]:
        """Installs, changes, removes, and recovers the exact package."""

        return run_apm_lifecycle(
            root=ROOT,
            apm=APM,
            staging_url=self.staging_url,
            client_name=self.client_name,
            version=self.version,
            trust_keys=TRUST_KEYS,
            package=self.package,
            platform=PLATFORM,
            probe=self.probe,
            outputs=self.outputs,
            closure=self.closure,
        )

    def write_report(self, recovered_generation: str, probe: dict[str, Any]) -> None:
        """Writes the scenario report after all effects and checks finish."""

        write_package_report(
            report_path=REPORT,
            request=self.request,
            case=self.case,
            started_at=self.started_at,
            started_seconds=self.started_seconds,
            platform=PLATFORM,
            expected_checks=EXPECTED_CHECKS,
            uname=UNAME,
            nix_store=NIX_STORE,
            apm=APM,
            probe=self.probe,
            package=self.package,
            version=self.version,
            outputs=self.outputs,
            closure=self.closure,
            objects=self.objects,
            imported_nar_hashes=self.imported_nar_hashes,
            recovered_generation=recovered_generation,
            probe_result=probe,
        )


def main() -> None:
    """Runs the package scenario and preserves every failure for the coordinator."""

    PackageScenario().execute()


if __name__ == "__main__":
    main()
