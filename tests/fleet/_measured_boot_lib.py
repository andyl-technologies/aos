"""Re-export shim for the measured-boot fleet test helper modules."""

from pathlib import Path
import sys

_pkg_dir = Path(__file__).resolve().parent / "_measured_boot"
if _pkg_dir.is_dir() and str(_pkg_dir) not in sys.path:
    sys.path.insert(0, str(_pkg_dir))

from attestation import canonical_json
from context import (
    MeasuredBootContext,
    SB_GUID,
    VARDEV,
    assert_external_cmdline_absent,
)
from verity import assert_tamper_rejected, assert_verified_root

__all__ = [
    "MeasuredBootContext",
    "SB_GUID",
    "VARDEV",
    "assert_external_cmdline_absent",
    "assert_tamper_rejected",
    "assert_verified_root",
    "canonical_json",
]
