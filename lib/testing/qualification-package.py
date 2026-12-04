"""Runs one native published-package qualification scenario.

The coordinator has already authenticated the release and downloaded the exact
public object graph. This program independently checks those bytes, imports the
signed NAR closure, exercises the user-facing APM lifecycle in private state,
and runs the package's immutable functional probe after installation and after
generation recovery. A report is written only after every operation succeeds.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
from typing import Any, BinaryIO

_SUPPORT_ROOT = pathlib.Path(__file__).resolve().parent
if (_SUPPORT_ROOT / "aos_qualification").is_dir() and str(_SUPPORT_ROOT) not in sys.path:
    sys.path.insert(0, str(_SUPPORT_ROOT))

from aos_qualification.common import (
    canonical as _common_canonical,
    digest as _common_digest,
    run_bytes as run,
)
from aos_qualification.nar import (
    NarInfo,
    canonical_sha256,
    one,
    resolve_nar_closure,
    write_export_trailer,
    write_u64,
)
from aos_qualification.scenario import (
    MANIFEST_OBJECT,
    build_scenario_report,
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
PROBE_RESULT_SCHEMA = "aos.release.package-functional-result/v1"
PROBE_REGISTRY_SCHEMA = "aos.release.package-probes/v1"
MAX_PROBE_RESULT_BYTES = 1024 * 1024
MAX_I_JSON_INTEGER = (1 << 53) - 1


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


def canonical(value: Any) -> bytes:
    """Encodes the canonical JSON form used by release evidence."""

    validate_json_value(value)
    return _common_canonical(value)


def digest(domain: str, value: Any) -> str:
    """Computes a domain-separated canonical SHA-256 identity."""

    validate_json_value(value)
    return _common_digest(domain, value)


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Builds one JSON object while rejecting repeated member names."""

    value: dict[str, Any] = {}
    for key, child in pairs:
        if key in value:
            raise RuntimeError(f"JSON object repeats member {key!r}")
        value[key] = child
    return value


def reject_non_integer_number(value: str) -> None:
    """Rejects every non-integer JSON number and non-finite extension."""

    raise RuntimeError(f"JSON contains unsupported number {value!r}")


def validate_json_value(value: Any) -> None:
    """Enforces the AOS integer-only I-JSON value constraints."""

    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        if abs(value) > MAX_I_JSON_INTEGER:
            raise RuntimeError("JSON integer is outside the exact I-JSON range")
        return
    if isinstance(value, list):
        for child in value:
            validate_json_value(child)
        return
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str) or not key.isascii():
                raise RuntimeError("JSON object member name is not ASCII")
            validate_json_value(child)
        return
    raise RuntimeError(f"JSON contains unsupported value type {type(value).__name__}")


def decode_json(raw: bytes, label: str) -> Any:
    """Decodes strict JSON without duplicate keys, floats, or extensions."""

    try:
        value = json.loads(
            raw,
            object_pairs_hook=unique_object,
            parse_float=reject_non_integer_number,
            parse_constant=reject_non_integer_number,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RuntimeError) as error:
        raise RuntimeError(f"invalid {label} JSON") from error
    validate_json_value(value)
    return value


def read_json(path: pathlib.Path) -> Any:
    """Reads a strict JSON document from an exact path."""

    with path.open("rb") as source:
        return decode_json(source.read(), str(path))


def write_canonical(path: pathlib.Path, value: Any) -> None:
    """Writes canonical JSON with the repository's required trailing newline."""

    path.write_bytes(canonical(value) + b"\n")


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

        imported: set[str] = set()

        def import_path(store_path: str) -> None:
            if store_path in imported:
                return
            info = self.closure[store_path]
            for reference in info.references:
                import_path(reference)
            artifact_id = self.closure_artifacts[store_path]
            artifact = self.artifacts[artifact_id]
            transport = pathlib.Path(self.objects[artifact_id])
            self.imported_nar_hashes[store_path] = self._import_nar(
                transport, info
            )
            declared_hash = artifact.get("nar_hash")
            if declared_hash is not None and canonical_sha256(
                declared_hash
            ) != self.imported_nar_hashes[store_path]:
                raise RuntimeError(f"uncompressed NAR hash differs for {artifact_id}")
            imported.add(store_path)

        for store_path in self.outputs.values():
            import_path(store_path)

    def _import_nar(self, transport: pathlib.Path, info: NarInfo) -> str:
        process = subprocess.Popen(
            [NIX_STORE, "--import"],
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
                [ZSTD, "-q", "-d", "-c", str(transport)],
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

    def validate_store_graph(self) -> None:
        """Compares Nix's realized references with the signed NAR graph."""

        roots = sorted(self.outputs.values())
        requisites = set(
            run([NIX_STORE, "--query", "--requisites", *roots])
            .stdout.decode()
            .splitlines()
        )
        if requisites != set(self.closure):
            raise RuntimeError("realized Nix closure differs from the signed manifest graph")
        for store_path, info in self.closure.items():
            references = tuple(
                sorted(
                    run([NIX_STORE, "--query", "--references", store_path])
                    .stdout.decode()
                    .splitlines()
                )
            )
            if references != tuple(sorted(info.references)):
                raise RuntimeError(f"Nix references differ for {store_path}")

    def validate_permissions(self) -> None:
        """Rejects writable regular files or directories in subject outputs."""

        for output_name, store_path in self.outputs.items():
            root = pathlib.Path(store_path)
            if root.is_symlink() or not root.exists():
                raise RuntimeError(f"package output {output_name} was not imported")
            for directory, names, files in os.walk(root, followlinks=False):
                directory_path = pathlib.Path(directory)
                self._validate_mode(directory_path)
                for name in names + files:
                    path = directory_path / name
                    if not path.is_symlink():
                        self._validate_mode(path)

    @staticmethod
    def _validate_mode(path: pathlib.Path) -> None:
        mode = path.stat().st_mode
        if mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise RuntimeError(f"package output contains a writable shared path: {path}")

    def exercise_apm(self) -> tuple[str, dict[str, Any], dict[str, Any]]:
        """Installs, changes, removes, and recovers the exact package."""

        common_environment = os.environ.copy()
        add = [
            APM,
            "registry",
            "add",
            self.staging_url,
            "--name",
            self.client_name,
            "--priority",
            "1000",
            "--tag",
            self.version,
        ]
        for key in TRUST_KEYS:
            add.extend(["--trust-key", key])
        run(add, environment=common_environment)

        run(
            [APM, "install", self.package, "--registry", self.client_name, "--yes"],
            environment=common_environment,
        )
        self._validate_profile_outputs(present=True)
        first_probe = self._run_probe("installed")
        run([APM, "verify", self.package], environment=common_environment)

        run([APM, "reinstall", self.package, "--yes"], environment=common_environment)
        self._validate_profile_outputs(present=True)
        run([APM, "verify", self.package], environment=common_environment)

        run([APM, "remove", self.package, "--yes"], environment=common_environment)
        self._validate_profile_outputs(present=False)
        run([APM, "rollback"], environment=common_environment)
        recovered_generation = self._validate_profile_outputs(present=True)
        run([APM, "verify", self.package], environment=common_environment)
        recovered_probe = self._run_probe("recovered")

        return recovered_generation, first_probe, recovered_probe

    def _profile_current(self) -> pathlib.Path:
        return pathlib.Path(os.environ["AOS_PROFILE_ROOT"]) / "per-user" / os.environ[
            "USER"
        ] / "current"

    def _validate_profile_outputs(self, *, present: bool) -> str:
        current = self._profile_current()
        if not current.is_symlink():
            raise RuntimeError("APM profile lacks its current generation link")
        generation = os.readlink(current)
        if not re.fullmatch(r"gen-[1-9][0-9]*", pathlib.Path(generation).name):
            raise RuntimeError("APM profile current link has an invalid generation")
        for store_path in [self.outputs["out"]]:
            store_hash = pathlib.Path(store_path).name.split("-", 1)[0]
            rooted = current / "usr" / store_hash
            if rooted.is_symlink() != present:
                state = "present" if present else "absent"
                raise RuntimeError(f"package output {store_path} is not {state} in APM profile")
            if present and pathlib.Path(os.path.realpath(rooted)) != pathlib.Path(store_path):
                raise RuntimeError("APM profile root resolves to another package output")
        return pathlib.Path(generation).name

    def _run_probe(self, label: str) -> dict[str, Any]:
        work = ROOT / f"probe-{label}"
        work.mkdir()
        report = work / "result.json"
        closure_path = ":".join(
            str(pathlib.Path(store_path) / directory)
            for store_path in sorted(self.closure)
            for directory in ("bin", "sbin")
            if (pathlib.Path(store_path) / directory).is_dir()
        )
        site_packages = (
            f"lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages"
        )
        closure_python_path = ":".join(
            str(pathlib.Path(store_path) / site_packages)
            for store_path in sorted(self.closure)
            if (pathlib.Path(store_path) / site_packages).is_dir()
        )
        closure_perl_path = ":".join(
            str(pathlib.Path(store_path) / "lib/perl5")
            for store_path in sorted(self.closure)
            if (pathlib.Path(store_path) / "lib/perl5").is_dir()
        )
        closure_data_path = ":".join(
            str(pathlib.Path(store_path) / "share")
            for store_path in sorted(self.closure)
            if (pathlib.Path(store_path) / "share").is_dir()
        )
        closure_include_path = ":".join(
            str(pathlib.Path(store_path) / "include")
            for store_path in sorted(self.closure)
            if (pathlib.Path(store_path) / "include").is_dir()
        )
        environment = {
            "HOME": str(work / "home"),
            "USER": os.environ["USER"],
            "TMPDIR": str(work / "tmp"),
            "LC_ALL": "C",
            "PATH": closure_path,
            "AOS_QUALIFICATION_PACKAGE": self.package,
            "AOS_QUALIFICATION_PLATFORM": PLATFORM,
            "AOS_QUALIFICATION_PACKAGE_OUTPUTS": canonical(self.outputs).decode(),
            "AOS_QUALIFICATION_PACKAGE_CLOSURE": canonical(
                sorted(self.closure)
            ).decode(),
            "AOS_QUALIFICATION_PACKAGE_PROFILE": str(self._profile_current()),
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
        run([self.probe], environment=environment, cwd=work)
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
            or result.get("package") != self.package
            or result.get("platform") != PLATFORM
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

    def write_report(self, recovered_generation: str, probe: dict[str, Any]) -> None:
        """Writes the scenario report after all effects and checks finish."""

        finished_at, finished_seconds = timestamp()
        machine = run([UNAME, "-m"]).stdout.decode().strip()
        kernel = run([UNAME, "-sr"]).stdout.decode().strip()
        nix_version = run([NIX_STORE, "--version"]).stdout.decode().strip()
        apm_version = run([APM, "--version"], environment=os.environ.copy()).stdout.decode().strip()
        environment = {
            "schema_version": "aos.release.package-environment/v1",
            "platform": PLATFORM,
            "machine": machine,
            "kernel": kernel,
            "nix_store": nix_version,
            "apm": apm_version,
            "probe": self.probe,
            "outputs": self.outputs,
            "closure_store_paths": sorted(self.closure),
        }
        checks = {
            "anonymous-download": {
                "passed": True,
                "detail": (
                    f"Rehashed {len(self.objects)} exact objects downloaded once with "
                    "anonymous HTTPS status 200."
                ),
            },
            "closure-verification": {
                "passed": True,
                "detail": (
                    f"Imported and rehashed {len(self.closure)} signed NAR closure members; "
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
        if list(checks) != EXPECTED_CHECKS:
            raise RuntimeError("package evidence differs from the evaluated check contract")
        operations = {
            "anonymous_objects": len(self.objects),
            "imported_nars": len(self.closure),
            "package_installs": 1,
            "package_changes": 1,
            "package_removals": 1,
            "generation_recoveries": 1,
            "functional_probe_runs": 2,
        }
        report = build_scenario_report(
            request=self.request,
            case=self.case,
            started_at=self.started_at,
            finished_at=finished_at,
            observed_seconds=max(0, finished_seconds - self.started_seconds),
            checks=checks,
            operations=operations,
            environment=environment,
            case_digest_fn=digest,
            case_schema=self.case["schema_version"],
            extra={
                "package": {
                    "name": self.package,
                    "version": self.version,
                    "role": self.case["package_role"],
                    "outputs": self.outputs,
                    "recovered_generation": recovered_generation,
                    "functional_probe": probe,
                    "nar_hashes": self.imported_nar_hashes,
                },
            },
        )
        write_canonical(REPORT, report)


def main() -> None:
    """Runs the package scenario and preserves every failure for the coordinator."""

    PackageScenario().execute()


if __name__ == "__main__":
    main()
