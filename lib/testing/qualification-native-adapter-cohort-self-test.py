"""Exercises native interruption, isolation, custody, and replay rejection."""

from __future__ import annotations

import sys
import unittest

from _qualification_native_adapter_self_test.fixtures import configure_from_argv

configure_from_argv(sys.argv)

from _qualification_native_adapter_self_test import (  # noqa: E402
    NativeCohortsAndValidationTests,
    NativeFlightsAndBarriersTests,
    NativeOperationSelectionTests,
)

__all__ = [
    "NativeCohortsAndValidationTests",
    "NativeFlightsAndBarriersTests",
    "NativeOperationSelectionTests",
]

if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]])
