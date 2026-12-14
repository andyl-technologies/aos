"""Guest context and boot/console helpers for the measured-boot fleet test."""

from __future__ import annotations

from dataclasses import dataclass
import os
import re
import time

import attestation
import verity

SB_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
VARDEV = "/dev/disk/by-partlabel/var"


@dataclass
class MeasuredBootContext:
    """Carries the target guest handle and Nix-injected tool paths."""

    target: object
    CS: str
    VS: str
    OBJCOPY: str
    JQ: str
    CMP: str
    MEASURE: str
    APM: str
    PACKAGE_RUNTIME: str
    TPM2_CHECKQUOTE: str
    TPM2_PCREXTEND: str
    TPM2_PCRREAD: str
    VAR_POLICY_MIGRATE: str
    MOUNT: str
    UMOUNT: str
    BOOTCTL: str
    COREUTILS: str
    UTIL_LINUX: str
    EFITOOLS: str
    SECURE_BOOT_TEST_KEYS: str
    SYSTEMD: str

    def read_pcr12(self) -> str:
        output = self.target.succeed(f"{self.TPM2_PCRREAD} sha256:12")
        match = re.search(r"^\s*12\s*:\s*0x([0-9A-Fa-f]+)\s*$", output, re.M)
        assert match is not None, output
        value = match.group(1).lower()
        assert len(value) == 64, output
        return value

    def serial_offset(self) -> int:
        try:
            return os.path.getsize(self.target.serial_log_path)
        except OSError:
            return 0

    def wait_serial(self, marker: str, offset: int, timeout: int = 300) -> str:
        deadline = time.monotonic() + timeout
        transcript = ""
        while time.monotonic() < deadline:
            try:
                with open(self.target.serial_log_path, "rb") as serial:
                    serial.seek(offset)
                    transcript = serial.read().decode("utf-8", errors="replace")
            except OSError:
                transcript = ""
            if marker in transcript:
                return transcript
            time.sleep(0.25)
        raise AssertionError(
            f"serial marker {marker!r} not observed:\n{transcript[-12000:]}"
        )

    def serial_since(self, offset: int) -> str:
        try:
            with open(self.target.serial_log_path, "rb") as serial:
                serial.seek(offset)
                return serial.read().decode("utf-8", errors="replace")
        except OSError:
            return ""

    def reboot_recovery_console(self) -> str:
        boundary = "AOS_TEST_RECOVERY_REBOOT_BOUNDARY"
        boundary_offset = self.serial_offset()
        self.target.succeed(f"echo {boundary} > /dev/ttyS0")
        self.wait_serial(boundary, boundary_offset)
        offset = self.serial_offset()
        self.target.execute(
            "(sleep 1; systemctl reboot) >/dev/null 2>&1 &", timeout=30
        )
        self.target.agent.close()
        transcript = self.wait_serial("AOS recovery>", offset)
        recovery_start = transcript.rfind("AOS signed recovery environment")
        assert recovery_start >= 0, transcript[-12000:]
        return transcript[recovery_start:]

    def efivar_byte(self, name: str) -> int:
        path = f"/sys/firmware/efi/efivars/{name}-{SB_GUID}"
        out = self.target.succeed(f"od -An -tu1 -j4 -N1 {path}").strip()
        return int(out)

    def var_source(self) -> str:
        # The /var mount source, read from /proc/mounts (no findmnt in
        # the agent's restricted PATH). Trailing `true` keeps the command
        # exit 0 -- the while loop otherwise returns the status of its
        # last (non-matching) iteration.
        return self.target.succeed(
            "while read -r dev mnt rest; do "
            'if [ "$mnt" = /var ]; then echo "$dev"; fi; '
            "done < /proc/mounts; true"
        ).strip()

    def assert_recurrent_substrate(self, label: str) -> None:
        # Repart convergence and stage-2 tmpfiles are lifecycle operations:
        # they run on every boot, while destructive formatting is guarded by
        # observed state inside the implementing tool/service.
        repart_log = self.target.succeed(
            "journalctl -b -u aos-repart.service --no-pager 2>&1"
        )
        assert "durable operator provisioning marker present" in repart_log, (
            f"{label}: repart did not perform its committed-layout pass:\n{repart_log}"
        )
        self.target.succeed("systemctl is-active systemd-tmpfiles-setup.service")
        entered = self.target.succeed(
            "systemctl show systemd-tmpfiles-setup.service "
            "-p ActiveEnterTimestampMonotonic --value"
        ).strip()
        assert int(entered) > 0, f"{label}: tmpfiles did not run in this boot"

    def mount_source(self, mountpoint: str) -> str:
        return self.target.succeed(
            "while read -r dev mnt rest; do "
            f'if [ "$mnt" = {mountpoint} ]; then echo "$dev"; fi; '
            "done < /proc/mounts; true"
        ).strip()

    def wait_multi_user(self, label: str) -> None:
        # The swtpm-backed enforcing/seal boot is slow (argon2 luksFormat
        # + many TPM PCR round-trips through the emulator), and 180s was
        # marginal -- multi-user occasionally landed just past it. Give it
        # the same generous budget as the harness boot timeout. The agent
        # autologins, so it stays reachable even if multi-user.target is
        # blocked; on timeout, dump what is still pending so an opaque
        # "deadline fired" becomes a named culprit.
        try:
            self.target.wait_until_succeeds(
                "systemctl is-active multi-user.target", timeout=420
            )
        except Exception:
            print(f"=== {label}: multi-user.target stalled — diagnostics ===")
            failed = self.target.succeed(
                "systemctl --failed --no-legend 2>&1 || true"
            ).strip()
            if failed:
                print("--- failed units ---")
                print(failed)
                for line in failed.splitlines():
                    fields = line.split()
                    unit = fields[1] if fields and fields[0] == "*" else fields[0]
                    print(f"--- journalctl -u {unit} -b ---")
                    print(
                        self.target.succeed(
                            f"journalctl -u {unit} -b --no-pager -n 120 2>&1 || true"
                        )
                    )
            for cmd in (
                "systemctl list-jobs --no-pager",
                "systemctl --failed --no-pager",
                "journalctl -b --no-pager | tail -n 80",
            ):
                print(f"--- {cmd} ---")
                print(self.target.succeed(f"{cmd} 2>&1 || true"))
            raise

    def assert_verified_root(self):
        return verity.assert_verified_root(self)

    def assert_tamper_rejected(
        self, root_hash: str, data_device: str, hash_device: str
    ) -> None:
        verity.assert_tamper_rejected(self, root_hash, data_device, hash_device)

    def assert_generation_attestation(
        self, root_hash: str, expected_pcr11: str
    ) -> None:
        attestation.assert_generation_attestation(self, root_hash, expected_pcr11)


def assert_external_cmdline_absent(transcript: str, fragment: str) -> None:
    kernel_cmdlines = [
        line.split("Command line:", 1)[1].strip()
        for line in transcript.splitlines()
        if "Command line:" in line
    ]
    assert kernel_cmdlines, transcript[-12000:]
    effective_cmdline = kernel_cmdlines[-1].split()
    assert fragment not in effective_cmdline, effective_cmdline
