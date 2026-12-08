"""CLI entrypoint for native operation cohort ability qualification.

The implementation lives in ``aos_qualification.ability``. This module preserves
the direct script entrypoint and re-exports module-level settings, machine
adapters, and check metadata for callers that load it via ``importlib``.
"""

from __future__ import annotations

import pathlib
import sys

_SUPPORT_ROOT = pathlib.Path(__file__).resolve().parent
if (_SUPPORT_ROOT / "aos_qualification").is_dir() and str(_SUPPORT_ROOT) not in sys.path:
    sys.path.insert(0, str(_SUPPORT_ROOT))

from aos_qualification.ability import (
    ASSEMBLY_MEDIA_TYPE,
    CHECK_DETAILS,
    FINALIZED_SET_MEDIA_TYPE,
    GENERATED_CHECK_DETAILS,
    GENERATED_CHECK_PREFIX_DETAILS,
    IMAGE_VARIANT,
    NATIVE_ADAPTER_PACKAGE_SUBJECT_SCHEMA,
    AbilityEnv,
    PublishedImageMachine,
    Scenario as _AbilityScenario,
    check_detail,
    load_support,
    local_artifact_id,
)

ENV = AbilityEnv.from_environ()

ROOT = ENV.root
REQUEST = ENV.request
OBJECTS = ENV.objects
PREDECESSOR_OBJECTS = ENV.predecessor_objects
REPORT = ENV.report
SCENARIO_REGISTRY = ENV.scenario_registry

PLATFORM = ENV.platform
SCENARIO_ID = ENV.scenario_id
EXPECTED_CHECKS = ENV.expected_checks
STAGING_HUB_URL = ENV.staging_hub_url
FIXTURE_CONTRACT = ENV.fixture_contract
FIXTURE_ARCHIVE = ENV.fixture_archive
RUNTIME_COMPANIONS = ENV.runtime_companions
FIXTURE_SCRIPT = ENV.fixture_script
SETUP_MODULE = ENV.setup_module
NATIVE_OPERATION_SPEC_PATH = ENV.native_operation_spec_path
QUALIFICATION_COHORTS = ENV.qualification_cohorts
MATRIX_COHORT_SUPPORT = ENV.matrix_cohort_support
IMAGE_SUPPORT = ENV.image_support
NAR_SUPPORT = ENV.nar_support

IMAGE = ENV.image
NAR = ENV.nar
NATIVE_IMAGE = ENV.native_image
NATIVE_CUSTODY = ENV.native_custody
MATRIX_COHORT = ENV.matrix_cohort


class Scenario(_AbilityScenario):
    """Scenario bound to this module's resolved ability environment."""

    default_env = ENV


if __name__ == "__main__":
    Scenario().run()
