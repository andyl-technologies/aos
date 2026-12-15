"""Exercises native service reconciliation without changing host resources.

This entrypoint configures the dynamic handler paths passed by Nix checks and
imports every domain test module under ``tests/services/native_handler/`` so
both direct execution and ``unittest`` discovery run all 101 test cases.
"""

from pathlib import Path
import sys
import unittest

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from native_handler import common  # noqa: E402

if __name__ == "__main__":
    common.configure_from_argv(sys.argv)

from native_handler.test_bus_and_sockets import BusAndSocketsTests  # noqa: E402, F401
from native_handler.test_configuration import ConfigurationProviderTests  # noqa: E402, F401
from native_handler.test_hardening_resources import HardeningResourcesTests  # noqa: E402, F401
from native_handler.test_hardening_sandbox import HardeningSandboxTests  # noqa: E402, F401
from native_handler.test_lifecycle_dependencies import ServiceLifecycleDependenciesTests  # noqa: E402, F401
from native_handler.test_lifecycle_states import ServiceLifecycleStatesTests  # noqa: E402, F401
from native_handler.test_private_storage import PrivateStorageRetirementTests  # noqa: E402, F401
from native_handler.test_projection import ImageProjectionTests  # noqa: E402, F401
from native_handler.test_service_units import ServiceUnitRenderingTests  # noqa: E402, F401

if __name__ == "__main__":
    unittest.main()
