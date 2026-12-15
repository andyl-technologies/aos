"""Checks network lowering and replay without changing the host network.

Configures the dynamic handler and vendor resolver paths passed by Nix checks
and imports all three test suites under ``tests/effects/network_handler/``.
"""

from pathlib import Path
import sys
import unittest

_SUITE_DIR = Path(__file__).resolve().parent / "network_handler"
if _SUITE_DIR.is_dir() and str(_SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(_SUITE_DIR))

import common  # noqa: E402

if __name__ == "__main__":
    common.configure_from_argv(sys.argv)

from test_native_network import NativeNetworkTests  # noqa: E402, F401
from test_parser import SystemdNetworkParserTests  # noqa: E402, F401
from test_readiness import NetworkReadinessTests  # noqa: E402, F401

if __name__ == "__main__":
    unittest.main()
