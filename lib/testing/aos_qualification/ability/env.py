"""Environment configuration and support-module loading for ability qualification."""

from __future__ import annotations

from dataclasses import dataclass
import importlib.util
import json
import os
import pathlib
import sys
from typing import Any

IMAGE_VARIANT = "server"
ASSEMBLY_MEDIA_TYPE = "application/vnd.aos.image.unsigned-assembly.v3+json"
FINALIZED_SET_MEDIA_TYPE = "application/vnd.aos.image.finalized-set.v1+json"
NATIVE_ADAPTER_PACKAGE_SUBJECT_SCHEMA = (
    "aos.qualification.native-operation-package-subject"
)


def load_support(name: str, path: pathlib.Path) -> Any:
    """Loads one immutable qualification support module."""

    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load qualification support {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules[name]
        raise
    return module


def local_artifact_id(identity: str) -> str:
    """Returns the stable finalizer-local suffix of an artifact identity."""

    return identity.rsplit("/", 1)[-1]


@dataclass(frozen=True)
class AbilityEnv:
    """Resolved paths, cohort inputs, and loaded support modules for an ability run."""

    root: pathlib.Path
    request: pathlib.Path
    objects: pathlib.Path
    predecessor_objects: pathlib.Path
    report: pathlib.Path
    scenario_registry: pathlib.Path
    platform: str
    scenario_id: str
    expected_checks: list[str]
    staging_hub_url: str
    fixture_contract: str
    fixture_archive: pathlib.Path
    runtime_companions: list[dict[str, Any]]
    fixture_script: pathlib.Path
    setup_module: pathlib.Path
    native_operation_spec_path: pathlib.Path | None
    qualification_cohorts: list[dict[str, Any]]
    matrix_cohort_support: pathlib.Path | None
    image_support: pathlib.Path
    nar_support: pathlib.Path
    image: Any
    nar: Any
    native_image: Any
    native_custody: Any
    matrix_cohort: Any

    @classmethod
    def from_environ(cls) -> AbilityEnv:
        """Builds an environment configuration and loads declared support modules."""

        root = pathlib.Path.cwd()
        native_spec_name = os.environ["AOS_QUALIFICATION_NATIVE_OPERATION_SPEC"]
        matrix_support_name = os.environ[
            "AOS_QUALIFICATION_NATIVE_ADAPTER_COHORT_SUPPORT"
        ]
        matrix_support = (
            pathlib.Path(matrix_support_name) if matrix_support_name else None
        )
        image_support = pathlib.Path(os.environ["AOS_QUALIFICATION_IMAGE_SUPPORT"])
        nar_support = pathlib.Path(os.environ["AOS_QUALIFICATION_NAR_SUPPORT"])

        image = load_support("aos_qualification_image_support", image_support)
        nar = load_support("aos_qualification_nar_support", nar_support)
        native_image = load_support(
            "aos_qualification_native_image",
            pathlib.Path(os.environ["AOS_QUALIFICATION_NATIVE_IMAGE_SUPPORT"]),
        )
        native_custody = load_support(
            "aos_qualification_native_custody",
            pathlib.Path(os.environ["AOS_QUALIFICATION_NATIVE_CUSTODY_SUPPORT"]),
        )
        matrix_cohort = (
            load_support("aos_qualification_native_adapter_cohort", matrix_support)
            if matrix_support is not None
            else None
        )

        return cls(
            root=root,
            request=root / "request.json",
            objects=root / "objects.json",
            predecessor_objects=root / "predecessor-objects.json",
            report=root / "scenario-report.json",
            scenario_registry=root / "scenario-registry.json",
            platform=os.environ["AOS_QUALIFICATION_PLATFORM"],
            scenario_id=os.environ["AOS_QUALIFICATION_SCENARIO_ID"],
            expected_checks=json.loads(os.environ["AOS_QUALIFICATION_CHECKS"]),
            staging_hub_url=os.environ["AOS_QUALIFICATION_STAGING_HUB_URL"],
            fixture_contract=os.environ["AOS_QUALIFICATION_FIXTURE_CONTRACT"],
            fixture_archive=pathlib.Path(
                os.environ["AOS_QUALIFICATION_FIXTURE_ARCHIVE"]
            ),
            runtime_companions=json.loads(
                os.environ["AOS_QUALIFICATION_CANDIDATE_RUNTIME_COMPANIONS"]
            ),
            fixture_script=pathlib.Path(
                os.environ["AOS_QUALIFICATION_FIXTURE_SCRIPT"]
            ),
            setup_module=pathlib.Path(os.environ["AOS_QUALIFICATION_SETUP_MODULE"]),
            native_operation_spec_path=(
                pathlib.Path(native_spec_name) if native_spec_name else None
            ),
            qualification_cohorts=json.loads(os.environ["AOS_QUALIFICATION_COHORTS"]),
            matrix_cohort_support=matrix_support,
            image_support=image_support,
            nar_support=nar_support,
            image=image,
            nar=nar,
            native_image=native_image,
            native_custody=native_custody,
            matrix_cohort=matrix_cohort,
        )
