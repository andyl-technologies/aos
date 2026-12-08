"""CLI entrypoint for the native published-image qualification scenario.

The implementation lives in ``aos_qualification.image``. This module preserves
the direct script entrypoint and re-exports module-level settings, VM transport
types, and archive helpers for callers that load it via ``importlib``.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import time
from typing import Any

_SUPPORT_ROOT = pathlib.Path(__file__).resolve().parent
if (_SUPPORT_ROOT / "aos_qualification").is_dir() and str(_SUPPORT_ROOT) not in sys.path:
    sys.path.insert(0, str(_SUPPORT_ROOT))

from aos_qualification.common import canonical, digest, hash_file, read_json, run
from aos_qualification.image import (
    CHECK_DETAILS,
    MAX_RECOVERY_EXECUTABLE_BYTES,
    MAX_RECOVERY_INITRD_BYTES,
    MAX_SERIAL_BUFFER_BYTES,
    Counts,
    ImageEnv,
    Scenario as _ImageScenario,
    VirtualMachine as _ImageVirtualMachine,
    available_port,
    cpu_identity,
    cpu_identity_text,
    decode_zstd_bounded as _decode_zstd_bounded,
    execution_host_platform as _execution_host_platform,
    first_identity,
    object_with_suffix,
    qemu_machine_version as _qemu_machine_version,
    read_newc_entries,
    read_remote_json,
)

ENV = ImageEnv.from_environ()

ROOT = ENV.root
REQUEST = ENV.request
OBJECTS = ENV.objects
PREDECESSOR_OBJECTS = ENV.predecessor_objects
REPORT = ENV.report

PLATFORM = ENV.platform
ASSESSMENT_ROOT = ENV.assessment_root
STAGING_HUB_URL = ENV.staging_hub_url
QEMU = ENV.qemu
QEMU_IMG = ENV.qemu_img
FIRMWARE_CODE = ENV.firmware_code
FIRMWARE_VARS = ENV.firmware_vars
SWTPM = ENV.swtpm
SGDISK = ENV.sgdisk
MKE2FS = ENV.mke2fs
ZSTD = ENV.zstd
SSH = ENV.ssh
SCP = ENV.scp
SSH_KEYGEN = ENV.ssh_keygen
OPENSSL = ENV.openssl
OBJCOPY = ENV.objcopy
NIX_STORE = ENV.nix_store
BOUND_IMAGE_VARIANT = ENV.bound_image_variant
PACKAGE_CHECKS = ENV.package_checks

BOOT_READY_TIMEOUT = ENV.boot_ready_timeout
REBOOT_TIMEOUT = ENV.reboot_timeout
REBOOT_READY_TIMEOUT = ENV.reboot_ready_timeout


def execution_host_platform() -> str:
    """Records the real Linux host separately from the emulated image subject."""

    return _execution_host_platform(PLATFORM)


def decode_zstd_bounded(source: pathlib.Path, destination: pathlib.Path) -> None:
    """Decodes one recovery initrd without allowing unbounded output."""

    _decode_zstd_bounded(source, destination, zstd_bin=ZSTD)


def qemu_machine_version(machine: str) -> str:
    """Resolves the concrete versioned QEMU machine name advertised by ``-machine help``."""

    return _qemu_machine_version(QEMU, machine)


class VirtualMachine(_ImageVirtualMachine):
    """VirtualMachine bound to this module's resolved environment."""

    default_env = ENV


class Scenario(_ImageScenario):
    """Scenario bound to this module's resolved environment and remote JSON hook."""

    default_env = ENV

    @classmethod
    def _read_remote_json(cls, machine: _ImageVirtualMachine, path: str) -> Any:
        return read_remote_json(machine, path)


if __name__ == "__main__":
    Scenario().run()
