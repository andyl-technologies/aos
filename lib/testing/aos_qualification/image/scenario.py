"""Top-level image qualification scenario orchestration and report assembly."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import subprocess
import time
from typing import Any

from ..common import canonical, digest, hash_file, read_json, run
from ..scenario import (
    MANIFEST_OBJECT,
    build_scenario_report,
    generate_ed25519_keypair,
    utc_timestamp,
    validate_manifest_binding,
    validate_staging_hub_url,
)
from .checks import CHECK_DETAILS
from .env import (
    ImageEnv,
    cpu_identity,
    cpu_identity_text,
    execution_host_platform,
    first_identity,
    object_with_suffix,
    qemu_machine_version,
)
from .recovery import RecoveryMixin
from .transition import TransitionMixin
from .vm import Counts, VirtualMachine
from .workload import WorkloadMixin


class Scenario(RecoveryMixin, WorkloadMixin, TransitionMixin):
    """Coordinates image format verification, guest lifecycle, transition, and report output."""

    default_env: ImageEnv | None = None

    def __init__(self, env: ImageEnv | None = None) -> None:
        resolved_env = env or self.default_env or ImageEnv.from_environ()
        self.env = resolved_env
        self.request = read_json(resolved_env.request)
        self.case = self.request["qualification_case"]
        self.expected_checks = set(json.loads(os.environ["AOS_QUALIFICATION_CHECKS"]))
        self.package_checks = resolved_env.package_checks
        self.package_mode = (
            self.case["id"] == f"package-function/aos-recovery/{resolved_env.platform}"
        )
        self.image_variant = (
            resolved_env.bound_image_variant if self.package_mode else None
        )
        self.objects: dict[str, str] = read_json(resolved_env.objects)
        self.predecessor_objects: dict[str, str] = read_json(
            resolved_env.predecessor_objects
        )
        self.counts = Counts()
        self.started = time.time()
        self.started_at = utc_timestamp(self.started)
        self.current: VirtualMachine | None = None
        self.recovery_bindings: list[dict[str, Any]] = []

        self.work = resolved_env.root / "image-work"
        self.work.mkdir()
        self.key = self.work / "ssh-key"
        public_key = generate_ed25519_keypair(resolved_env.ssh_keygen, self.key)
        self.host_config = self.work / "host.nix"
        self.host_config.write_text(self._host_config(public_key), encoding="utf-8")

    @staticmethod
    def _host_config(public_key: str) -> str:
        return f'''{{ config, ... }}: {{
  aos.roles.server.enable = true;
  aos.services.ssh.enable = true;
  aos.services.ssh.permitRootLogin = "prohibit-password";
  aos.networking.hostName = "qualification-initial";
  aos.abilities.configuration.operations.file.effects.qualification-root-key.input = {{
    path = "/etc/ssh/authorized_keys/root";
    content = "{public_key}\\n";
    mode = "0600";
  }};
}}
'''

    def validate_inputs(self) -> None:
        if self.env.platform not in {"x86_64-linux", "aarch64-linux"}:
            raise RuntimeError("image scenario supports only Linux release platforms")
        execution_host_platform(self.env.platform)
        if self.request["platform"] != self.env.platform:
            raise RuntimeError("request platform differs from the image subject platform")
        if self.package_mode:
            if (
                self.case.get("schema_version") != "aos.release.qualification-case/v2"
                or self.case["requirement_id"] != "package-function"
                or self.case["phase"] != "staging"
                or self.case["platform"] != self.env.platform
                or self.case.get("target") is not None
                or self.case.get("claim") is not None
                or set(self.case["checks"]) != self.package_checks
                or self.image_variant is None
                or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", self.image_variant) is None
            ):
                raise RuntimeError("recovery package case differs from the implemented program")
        else:
            if self.case["target"]["kind"] != "image" or self.case["phase"] != "staging":
                raise RuntimeError("scenario received a non-staging image claim")
            if self.case["claim"]["minimum_assurance"] != "A2":
                raise RuntimeError("scenario requires the A2 image claim")
            if set(self.case["checks"]) != self.expected_checks:
                raise RuntimeError("image claim check set differs from the implemented program")
        if self.case.get("predecessor") is None or not self.predecessor_objects:
            raise RuntimeError("image transition lacks its verified retained predecessor")
        self.registry_client, self.staging_url = validate_staging_hub_url(
            self.env.staging_hub_url, self.request["registry"]
        )

        candidate_manifest = read_json(pathlib.Path(self.objects[MANIFEST_OBJECT]))
        predecessor_manifest = read_json(
            pathlib.Path(self.predecessor_objects[MANIFEST_OBJECT])
        )
        validate_manifest_binding(
            candidate_manifest,
            expected_registry=self.request["registry"],
            expected_release_id=self.request["release_id"],
            expected_digest=self.request["manifest_digest"],
            label="candidate manifest differs from the executor request",
        )
        validate_manifest_binding(
            predecessor_manifest,
            expected_registry=self.case["predecessor"]["registry"],
            expected_release_id=self.case["predecessor"]["release_id"],
            expected_digest=self.case["predecessor"]["manifest_digest"],
            label="retained predecessor differs from the frozen transition",
        )
        self.candidate_manifest = candidate_manifest
        self.predecessor_manifest = predecessor_manifest
        self.candidate_version = candidate_manifest["payload"]["version"]
        self.predecessor_version = predecessor_manifest["payload"]["version"]

        if self.package_mode:
            self._validate_recovery_subjects(candidate_manifest)
            self._validate_recovery_subjects(predecessor_manifest)
            self.assessment = None
            return

        target = self.case["target"]["id"]
        assessment_path = self.env.assessment_root / f"{target}.json"
        if assessment_path.is_symlink() or not assessment_path.is_file():
            raise RuntimeError("reviewed image target assessment is missing or is a symlink")
        raw = assessment_path.read_bytes()
        self.assessment = json.loads(raw)
        if raw != canonical(self.assessment) + b"\n":
            raise RuntimeError("reviewed assessment is not canonical JSON")
        profile = self.case["target"]["environment"]
        profile_digest = digest("aos.release.environment-profile/v1", profile)
        if self.assessment["scope_digest"] != profile_digest:
            raise RuntimeError("reviewed assessment covers another environment profile")

    def _stream_decompressed_sha256(self, decoder: list[str], label: str) -> str:
        process = subprocess.Popen(decoder, stdout=subprocess.PIPE)
        hashed = hashlib.sha256()
        if process.stdout is None:
            raise RuntimeError(f"{label} decoder did not expose its output pipe")
        while block := process.stdout.read(8 * 1024 * 1024):
            hashed.update(block)
        if process.wait() != 0:
            raise RuntimeError(f"{label} decompression failed")
        return hashed.hexdigest()

    def verify_formats(self) -> None:
        _, logical = object_with_suffix(self.objects, "logical-disk")
        _, raw = object_with_suffix(self.objects, "raw")
        _, raw_xz = object_with_suffix(self.objects, "raw-xz")
        _, qcow2 = object_with_suffix(self.objects, "qcow2")
        _, qcow2_xz = object_with_suffix(self.objects, "qcow2-xz")
        _, vmdk = object_with_suffix(self.objects, "vmdk")
        _, vmdk_xz = object_with_suffix(self.objects, "vmdk-xz")
        _, vhd = object_with_suffix(self.objects, "vhd")
        _, vhd_xz = object_with_suffix(self.objects, "vhd-xz")

        expected = hash_file(logical)
        if self._stream_decompressed_sha256([self.env.zstd, "-q", "-d", "-c", str(raw)], "zstd") != expected:
            raise RuntimeError("compressed raw image differs from the logical disk")
        if self._stream_decompressed_sha256([self.env.xz, "-q", "-d", "-c", "--", str(raw_xz)], "xz") != expected:
            raise RuntimeError("xz-compressed raw image differs from the logical disk")
        for image_format, path, xz_path in (
            ("qcow2", qcow2, qcow2_xz),
            ("vmdk", vmdk, vmdk_xz),
            ("vpc", vhd, vhd_xz),
        ):
            run(
                [
                    self.env.qemu_img,
                    "compare",
                    "-f",
                    "raw",
                    "-F",
                    image_format,
                    str(logical),
                    str(path),
                ]
            )
            if (
                self._stream_decompressed_sha256([self.env.xz, "-q", "-d", "-c", "--", str(xz_path)], "xz")
                != hash_file(path)
            ):
                raise RuntimeError(f"xz-compressed {image_format} image differs from its canonical encoding")

    def enroll(self, machine: VirtualMachine) -> str:
        machine.start()
        machine.ssh(
            "test $(od -An -tu1 -j4 -N1 "
            "/sys/firmware/efi/efivars/"
            "SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c) -eq 1"
        )
        machine.ssh("test -e /dev/tpm0 && test -e /sys/class/tpm/tpm0")
        machine.ssh("PATH=/usr/bin:/usr/sbin:/bin:/sbin aos-sb-enroll", timeout=300)
        machine.reboot()
        machine.ssh(
            "test $(od -An -tu1 -j4 -N1 "
            "/sys/firmware/efi/efivars/"
            "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c) -eq 1"
        )
        machine.ssh("findmnt -n -o SOURCE /var | grep -Fx /dev/mapper/var")
        # Mapper paths can be block nodes rather than symlinks. Resolve the
        # mounted device through its unpadded kernel major/minor number.
        machine.ssh(
            "set -eu; "
            "var_device=$(findmnt -n -r -o MAJ:MIN /var); "
            "grep -Eq '^CRYPT-LUKS2-' /sys/dev/block/$var_device/dm/uuid"
        )
        machine.ssh("findmnt -n -o FSTYPE,OPTIONS / | grep -E '^erofs .*ro'")
        machine.ssh(
            "set -eu; "
            "grep -Eq '(^| )roothash=[0-9a-f]{64}($| )' /proc/cmdline; "
            "root_device=$(findmnt -n -r -o MAJ:MIN /); "
            "grep -Eq '^CRYPT-VERITY|^verity-' /sys/dev/block/$root_device/dm/uuid"
        )
        machine.ssh(
            "set -eu; "
            "systemctl is-active --quiet aos-image-measurement-index.service; "
            "test -s /run/systemd/tpm2-pcr-signature.json"
        )
        recovery_key = machine.ssh("cat /run/aos-var-recovery.key").strip()
        if not recovery_key:
            raise RuntimeError("first enforcing boot did not produce the escrow recovery key")
        return recovery_key

    def exercise_candidate(self) -> None:
        _, qcow2 = object_with_suffix(self.objects, "qcow2")
        machine = VirtualMachine(
            "candidate",
            qcow2,
            self.host_config,
            self.key,
            self.counts,
            env=self.env,
        )
        self.current = machine
        self.enroll(machine)

        self._assert_release(machine, self.candidate_version, "candidate")

        machine.ssh("test -s /var/lib/aos-provisioning/audit.json")
        machine.ssh("systemctl is-active --quiet sshd.service")
        machine.ssh(
            "for attempt in $(seq 1 150); do "
            "resolvectl query aos.andyl.org >/dev/null 2>&1 && exit 0; "
            "sleep 2; done; exit 1",
            timeout=330,
        )
        machine.ssh(
            "for attempt in $(seq 1 150); do "
            "timedatectl show -p NTPSynchronized --value | grep -Fx yes && exit 0; "
            "sleep 2; done; exit 1",
            timeout=330,
        )
        machine.ssh("grep -Fx tier=testing /etc/aos/release-profile")
        machine.ssh(
            "test ! -e /usr/share/aos-test-agent && "
            "test ! -e /nix/var/nix/.aos-test-fixture"
        )

        self._exercise_configuration_and_packages(machine)
        for _ in range(9):
            machine.reboot()
            self._assert_persistent_workload(machine)
        for _ in range(3):
            machine.power_cycle()
            machine.ssh(
                "test $(od -An -tu1 -j4 -N1 "
                "/sys/firmware/efi/efivars/"
                "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c) -eq 1"
            )
            machine.ssh("test -e /dev/tpm0")
            self._assert_persistent_workload(machine)

        machine.ssh("apm clean --system --generations --keep 3")
        machine.ssh(
            "test $(find /var/lib/profiles/system -maxdepth 1 "
            "-type d -name 'gen-*' | wc -l) -le 4"
        )
        self._exercise_pressure(machine)
        self._assert_persistent_workload(machine)
        machine.ssh("systemctl poweroff", check=False)
        machine._wait_exit(180)
        machine.stop_processes()

    def write_report(self) -> None:
        metadata_id, metadata_path = object_with_suffix(self.objects, "metadata")
        metadata = read_json(metadata_path)
        capabilities_digest = digest("aos.image.capabilities/v1", metadata["capabilities"])
        if self.current is None:
            raise RuntimeError("image scenario has no executed guest for its inventory")
        guest = self.current
        guest_kernel = guest.ssh("uname -r").strip()
        if guest_kernel != metadata["capabilities"]["kernel_release"]:
            raise RuntimeError("executed kernel differs from image capability metadata")
        qemu_version = run([self.env.qemu, "--version"]).stdout.splitlines()[0]
        host_kernel = os.uname().release
        host_platform = execution_host_platform(self.env.platform)
        host_board = first_identity(
            ["/sys/class/dmi/id/product_name", "/proc/device-tree/model"],
            os.uname().nodename,
        )
        host_chipset = first_identity(
            ["/sys/class/dmi/id/board_name", "/sys/class/dmi/id/sys_vendor"],
            host_board,
        )
        host_cpu = cpu_identity(pathlib.Path("/proc/cpuinfo"))
        guest_cpu = cpu_identity_text(guest.ssh("cat /proc/cpuinfo"))
        machine_name = "q35" if self.env.platform == "x86_64-linux" else "virt"
        machine_version = qemu_machine_version(self.env.qemu, machine_name)
        acceleration = "kvm" if self.env.platform == "x86_64-linux" else "tcg"
        cpu_model = "host" if self.env.platform == "x86_64-linux" else "max"
        firmware_vendor = guest.ssh("cat /sys/firmware/efi/fw_vendor").strip()
        if not firmware_vendor:
            raise RuntimeError("guest did not expose its UEFI firmware vendor")
        firmware_build = pathlib.Path(self.env.firmware_code).parents[1].name
        firmware = f"{firmware_vendor} ({firmware_build})"
        block_address = guest.ssh(
            "basename $(readlink -f /sys/class/block/vda/device)"
        ).strip()
        block_driver = guest.ssh(
            "basename $(readlink -f /sys/class/block/vda/device/driver)"
        ).strip()
        network_identity = guest.ssh(
            "for interface in /sys/class/net/*; do "
            "test $(basename $interface) = lo || { "
            "basename $(readlink -f $interface/device); "
            "basename $(readlink -f $interface/device/driver); break; }; done"
        ).splitlines()
        if (
            block_driver != "virtio_blk"
            or len(network_identity) != 2
            or network_identity[1] != "virtio_net"
        ):
            raise RuntimeError("guest virtio devices do not have the required bound drivers")
        devices = [
            {
                "address": block_address,
                "bus": "virtio",
                "vendor": None,
                "product": None,
                "revision": None,
                "driver": block_driver,
                "firmware_revision": None,
            },
            {
                "address": network_identity[0],
                "bus": "virtio",
                "vendor": None,
                "product": None,
                "revision": None,
                "driver": network_identity[1],
                "firmware_revision": None,
            },
        ]
        environment = {
            "schema_version": "aos.release.environment-inventory/v1",
            "layers": [
                {
                    "platform": host_platform,
                    "backend": {"kind": "physical", "board": host_board, "chipset": host_chipset},
                    "cpu": host_cpu,
                    "kernel_release": host_kernel,
                },
                {
                    "platform": self.env.platform,
                    "backend": {
                        "kind": "qemu",
                        "machine": machine_name,
                        "machine_version": machine_version,
                        "version": qemu_version,
                        "accelerator": acceleration,
                        "cpu_model": cpu_model,
                    },
                    "cpu": guest_cpu,
                    "kernel_release": guest_kernel,
                },
            ],
            "boot": "systemd-boot-uki",
            "firmware": firmware,
            "security": {
                "secure_boot": True,
                "measured_boot": True,
                "verity": True,
                "encrypted_state": True,
                "persistent_firmware": True,
            },
            "resources": {"cpus": 2, "memory_mib": 8192, "disk_mib": 32768},
            "devices": devices,
            "image_capabilities_digest": capabilities_digest,
        }
        details = {
            check: {"passed": True, "detail": CHECK_DETAILS[check]}
            for check in self.case["checks"]
        }
        finished = time.time()
        report = build_scenario_report(
            request=self.request,
            case=self.case,
            started_at=self.started_at,
            finished_at=utc_timestamp(finished),
            observed_seconds=int(finished - self.started),
            checks=details,
            operations={
                "reboot_cycles": self.counts.reboot_cycles,
                "cold_boot_cycles": self.counts.cold_boot_cycles,
                "update_rollback_cycles": self.counts.update_rollback_cycles,
                "workload_operations": self.counts.workload_operations,
                "data_integrity_failures": 0,
            },
            environment=environment,
        )
        if self.package_mode and len(self.recovery_bindings) != 4:
            raise RuntimeError("recovery package report lacks both slots in both generations")
        if not self.package_mode:
            report["assessment"] = self.assessment
            report["capabilities"] = {
                "metadata_artifact": metadata_id,
                "metadata": metadata,
            }
        else:
            report["recovery_binding"] = {
                "schema_version": "aos.release.recovery-package-binding/v1",
                "system_variant": self.image_variant,
                "generations": self.recovery_bindings,
            }
        if (
            self.counts.reboot_cycles < 10
            or self.counts.cold_boot_cycles < 3
            or self.counts.update_rollback_cycles < 3
        ):
            raise RuntimeError("image operation floors were not reached")
        self.env.report.write_bytes(canonical(report))

    def run(self) -> None:
        try:
            self.validate_inputs()
            self.verify_recovery_package_binding()
            self.verify_formats()
            self.exercise_candidate()
            self.exercise_transition()
            self.write_report()
        finally:
            if self.current is not None:
                self.current.stop_processes()
