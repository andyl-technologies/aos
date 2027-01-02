"""Environment settings, host/guest inspection, and small helpers for image qualification."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import pathlib
import re
import socket
from typing import Any

from ..common import run

MAX_RECOVERY_INITRD_BYTES = 2 * 1024 * 1024 * 1024
MAX_RECOVERY_EXECUTABLE_BYTES = 128 * 1024 * 1024
MAX_SERIAL_BUFFER_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class ImageEnv:
    """Resolved paths and host tool locations for an image qualification attempt."""

    root: pathlib.Path
    request: pathlib.Path
    objects: pathlib.Path
    predecessor_objects: pathlib.Path
    report: pathlib.Path
    platform: str
    assessment_root: pathlib.Path
    staging_hub_url: str
    qemu: str
    qemu_img: str
    firmware_code: str
    firmware_vars: str
    swtpm: str
    sgdisk: str
    mke2fs: str
    xz: str
    zstd: str
    ssh: str
    scp: str
    ssh_keygen: str
    openssl: str
    objcopy: str
    nix_store: str
    bound_image_variant: str | None
    package_checks: frozenset[str]
    boot_ready_timeout: int
    reboot_timeout: int
    reboot_ready_timeout: int

    @classmethod
    def from_environ(cls) -> ImageEnv:
        """Builds an environment configuration from the executor environment variables."""

        root = pathlib.Path.cwd()
        platform = os.environ["AOS_QUALIFICATION_PLATFORM"]
        # Hosted AArch64 boots under TCG and can advance guest time several times
        # more slowly than wall time when image qualifications share the build
        # host. Keep native KVM deadlines tight while allowing emulated guests to
        # finish the same boot and reboot sequence.
        is_arm = platform == "aarch64-linux"
        return cls(
            root=root,
            request=root / "request.json",
            objects=root / "objects.json",
            predecessor_objects=root / "predecessor-objects.json",
            report=root / "scenario-report.json",
            platform=platform,
            assessment_root=pathlib.Path(os.environ["AOS_QUALIFICATION_ASSESSMENTS"]),
            staging_hub_url=os.environ["AOS_QUALIFICATION_STAGING_HUB_URL"],
            qemu=os.environ["AOS_QUALIFICATION_QEMU"],
            qemu_img=os.environ["AOS_QUALIFICATION_QEMU_IMG"],
            firmware_code=os.environ["AOS_QUALIFICATION_FIRMWARE_CODE"],
            firmware_vars=os.environ["AOS_QUALIFICATION_FIRMWARE_VARS"],
            swtpm=os.environ["AOS_QUALIFICATION_SWTPM"],
            sgdisk=os.environ["AOS_QUALIFICATION_SGDISK"],
            mke2fs=os.environ["AOS_QUALIFICATION_MKE2FS"],
            xz=os.environ["AOS_QUALIFICATION_XZ"],
            zstd=os.environ["AOS_QUALIFICATION_ZSTD"],
            ssh=os.environ["AOS_QUALIFICATION_SSH"],
            scp=os.environ["AOS_QUALIFICATION_SCP"],
            ssh_keygen=os.environ["AOS_QUALIFICATION_SSH_KEYGEN"],
            openssl=os.environ["AOS_QUALIFICATION_OPENSSL"],
            objcopy=os.environ["AOS_QUALIFICATION_OBJCOPY"],
            nix_store=os.environ["AOS_QUALIFICATION_NIX_STORE"],
            bound_image_variant=os.environ.get("AOS_QUALIFICATION_BOUND_IMAGE_VARIANT"),
            package_checks=frozenset(
                json.loads(os.environ.get("AOS_QUALIFICATION_PACKAGE_CHECKS", "[]"))
            ),
            boot_ready_timeout=3600 if is_arm else 600,
            reboot_timeout=3600 if is_arm else 720,
            reboot_ready_timeout=3600 if is_arm else 420,
        )


def execution_host_platform(platform: str) -> str:
    """Records the real Linux host separately from the emulated image subject."""

    host = os.uname()
    architecture = {"arm64": "aarch64"}.get(host.machine, host.machine)
    if host.sysname != "Linux" or architecture not in {"x86_64", "aarch64"}:
        raise RuntimeError("image qualification requires a supported Linux host")
    if platform == "x86_64-linux" and architecture != "x86_64":
        raise RuntimeError("x86_64 KVM qualification requires an x86_64 host")
    return f"{architecture}-linux"


def object_with_suffix(objects: dict[str, str], suffix: str) -> tuple[str, pathlib.Path]:
    """Selects the unique downloaded object whose identifier ends with ``/<suffix>``."""

    matches = [
        (name, pathlib.Path(path))
        for name, path in objects.items()
        if name.endswith("/" + suffix)
    ]
    if len(matches) != 1:
        raise RuntimeError(f"expected one {suffix!r} object, found {len(matches)}")
    return matches[0]


def available_port() -> int:
    """Allocates an ephemeral local TCP port for QEMU SSH forwarding."""

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def read_remote_json(machine: Any, path: str) -> Any:
    """Reads and decodes a JSON file from a running guest over SSH."""

    return json.loads(machine.ssh(f"cat {path}"))


def cpu_identity(path: pathlib.Path) -> dict[str, Any]:
    """Parses host CPU identity fields from ``/proc/cpuinfo``."""

    return cpu_identity_text(path.read_text(encoding="utf-8", errors="replace"))


def first_identity(paths: list[str], fallback: str) -> str:
    """Reads the first non-empty DMI/device-tree identity file, or returns fallback."""

    for name in paths:
        path = pathlib.Path(name)
        try:
            value = path.read_text(encoding="utf-8", errors="replace").rstrip("\x00\n ")
        except OSError:
            continue
        if value:
            return value
    return fallback


def qemu_machine_version(qemu_bin: str, machine: str) -> str:
    """Resolves the concrete versioned QEMU machine name advertised by ``-machine help``."""

    output = run([qemu_bin, "-machine", "help"]).stdout
    line = None
    for candidate in output.splitlines():
        fields = candidate.split(maxsplit=1)
        if fields and fields[0] == machine:
            line = candidate
            break
    if line is None:
        raise RuntimeError(f"QEMU does not advertise the selected {machine!r} machine")
    alias = re.search(r"\(alias of ([^)]+)\)", line)
    return alias.group(1) if alias is not None else machine


def cpu_identity_text(text: str) -> dict[str, Any]:
    """Extracts structured CPU vendor/model/feature fields from ``/proc/cpuinfo`` text."""

    fields: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            fields.setdefault(key.strip(), value.strip())
    features = fields.get("flags", fields.get("Features", "")).split()
    vendor = fields.get("vendor_id", fields.get("CPU implementer", "unknown"))
    model = fields.get("model name", fields.get("CPU part", os.uname().machine))
    return {
        "vendor": vendor,
        "model": model,
        "sku": None,
        "revision": fields.get("stepping", fields.get("CPU revision")),
        "microcode": fields.get("microcode"),
        "features": sorted(set(features)),
    }
