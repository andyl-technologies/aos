"""QEMU, swtpm, serial console, and SSH lifecycle management for image qualification."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import pathlib
import shutil
import socket
import subprocess
import threading
import time

from ..common import run
from .env import ImageEnv, MAX_SERIAL_BUFFER_BYTES, available_port


@dataclass
class Counts:
    """Tracks observed boot, transition, and workload operation counts."""

    reboot_cycles: int = 0
    cold_boot_cycles: int = 0
    update_rollback_cycles: int = 0
    workload_operations: int = 0


class VirtualMachine:
    """Owns one persistent QEMU disk, firmware store, TPM, and SSH endpoint."""

    default_env: ImageEnv | None = None
    attach_host_config: bool = True
    qemu: subprocess.Popen[bytes] | None = None
    swtpm: subprocess.Popen[bytes] | None = None
    serial: socket.socket | None = None

    def __init__(
        self,
        name: str,
        source: pathlib.Path,
        host_config: pathlib.Path,
        ssh_key: pathlib.Path,
        counts: Counts,
        recovery_media: pathlib.Path | None = None,
        extra_disks: list[dict[str, int]] | None = None,
        attach_host_config: bool = True,
        *,
        env: ImageEnv | None = None,
    ) -> None:
        resolved_env = env or self._env()
        self.env = resolved_env
        self.name = name
        self.root = resolved_env.root / name
        self.root.mkdir()
        self.disk = self.root / "disk.raw"
        vars_name = (
            "OVMF_VARS.fd"
            if resolved_env.platform == "x86_64-linux"
            else "AAVMF_VARS.json"
        )
        self.vars = self.root / vars_name
        self.serial_socket = self.root / "serial.sock"
        self.serial_log = self.root / "serial.log"
        self.tpm_socket = self.root / "tpm.sock"
        self.tpm_state = self.root / "tpm-state"
        self.tpm_state.mkdir()
        self.qemu_log = self.root / "qemu.log"
        self.swtpm_log = self.root / "swtpm.log"
        self.host_config = host_config
        self.attach_host_config = attach_host_config
        self.ssh_key = ssh_key
        self.recovery_media = recovery_media
        self.extra_disks: list[pathlib.Path] = []
        self.port = available_port()
        self.counts = counts
        self.qemu: subprocess.Popen[bytes] | None = None
        self.swtpm: subprocess.Popen[bytes] | None = None
        self.serial: socket.socket | None = None
        self.serial_bytes = bytearray()
        self.serial_discarded = 0
        self.serial_lock = threading.Lock()

        run([resolved_env.qemu_img, "convert", "-O", "raw", str(source), str(self.disk)])
        with self.disk.open("r+b") as output:
            output.truncate(32768 * 1024 * 1024)
        run([resolved_env.sgdisk, "-e", str(self.disk)])
        for index, disk in enumerate(extra_disks or [], start=1):
            path = self.root / f"extra-{index}.raw"
            with path.open("wb") as output:
                output.truncate(disk["sizeMiB"] * 1024 * 1024)
            self.extra_disks.append(path)
        if resolved_env.platform == "x86_64-linux":
            shutil.copyfile(resolved_env.firmware_vars, self.vars)
        else:
            self.vars.write_text(
                json.dumps({"version": 2, "variables": []}) + "\n",
                encoding="ascii",
            )

    def _env(self) -> ImageEnv:
        bound = getattr(self, "env", None)
        if bound is not None:
            return bound
        if self.default_env is not None:
            return self.default_env
        return ImageEnv.from_environ()

    def _start_swtpm(self) -> None:
        env = self._env()
        if self.tpm_socket.exists():
            self.tpm_socket.unlink()
        with self.swtpm_log.open("ab") as log:
            self.swtpm = subprocess.Popen(
                [
                    env.swtpm,
                    "socket",
                    "--tpm2",
                    f"--tpmstate=dir={self.tpm_state}",
                    f"--ctrl=type=unixio,path={self.tpm_socket}",
                    "--flags=startup-clear",
                    "--log=level=5",
                ],
                stdout=log,
                stderr=log,
            )
        self._wait_path(
            self.tpm_socket,
            10,
            process=self.swtpm,
            log_path=self.swtpm_log,
            label=f"{self.name} swtpm",
        )

    @staticmethod
    def _log_tail(path: pathlib.Path, max_bytes: int = 8192) -> str:
        try:
            with path.open("rb") as source:
                source.seek(0, os.SEEK_END)
                size = source.tell()
                source.seek(max(0, size - max_bytes))
                return source.read().decode(errors="replace").strip()
        except OSError:
            return ""

    @classmethod
    def _wait_path(
        cls,
        path: pathlib.Path,
        timeout: int,
        *,
        process: subprocess.Popen[bytes] | None = None,
        log_path: pathlib.Path | None = None,
        label: str = "process",
    ) -> None:
        deadline = time.monotonic() + timeout
        while not path.exists():
            if process is not None and process.poll() is not None:
                tail = cls._log_tail(log_path) if log_path is not None else ""
                detail = f"\n{tail}" if tail else ""
                raise RuntimeError(
                    f"{label} exited ({process.returncode}) before creating {path}{detail}"
                )
            if time.monotonic() >= deadline:
                tail = cls._log_tail(log_path) if log_path is not None else ""
                detail = f"\n{tail}" if tail else ""
                raise RuntimeError(f"timed out waiting for {path}{detail}")
            time.sleep(0.05)

    def _arguments(self) -> list[str]:
        env = self._env()
        arguments = [env.qemu]
        if env.platform == "x86_64-linux":
            if not os.access("/dev/kvm", os.R_OK | os.W_OK):
                raise RuntimeError(
                    "the x86_64 image qualification target requires accessible KVM"
                )
            arguments += [
                "-machine", "q35,smm=on,accel=kvm",
                "-cpu", "host",
                "-global", "driver=cfi.pflash01,property=secure,value=on",
                "-global", "ICH9-LPC.disable_s3=1",
                "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={env.firmware_code}",
                "-drive", f"if=pflash,unit=1,format=raw,file={self.vars}",
            ]
            tpm_device = "tpm-tis,tpmdev=tpm0"
        else:
            arguments += [
                "-machine", "virt,accel=tcg",
                "-cpu", "max",
                "-bios", env.firmware_code,
                "-device", f"uefi-vars-sysbus,jsonfile={self.vars}",
            ]
            tpm_device = "tpm-tis-device,tpmdev=tpm0"
        arguments += [
            "-m", "8192",
            "-smp", "2",
            "-nographic",
            "-monitor", "none",
            "-drive", f"file={self.disk},format=raw,if=virtio",
            "-nic", f"user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:{self.port}-:22",
        ]
        if self.attach_host_config:
            arguments += [
                "-fw_cfg",
                f"name=opt/org.andyl/host-nix,file={self.host_config}",
            ]
        arguments += [
            "-chardev", f"socket,id=serial,path={self.serial_socket},server=on,wait=off",
            "-serial", "chardev:serial",
            "-device", "virtio-rng-pci",
            "-chardev", f"socket,id=chrtpm,path={self.tpm_socket}",
            "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
            "-device", tpm_device,
        ]
        for disk in self.extra_disks:
            arguments += ["-drive", f"file={disk},format=raw,if=virtio"]
        if self.recovery_media is not None:
            arguments += [
                "-drive", f"id=recovery,file={self.recovery_media},format=raw,if=none",
                "-device", "qemu-xhci,id=recovery-usb",
                "-device",
                "usb-storage,drive=recovery,bus=recovery-usb.0,"
                "serial=aos-recovery-media,removable=on",
            ]
        return arguments

    def start(self) -> None:
        env = self._env()
        self._start_swtpm()
        if self.serial_socket.exists():
            self.serial_socket.unlink()
        with self.qemu_log.open("ab") as log:
            self.qemu = subprocess.Popen(self._arguments(), stdout=log, stderr=log)
        self._wait_path(
            self.serial_socket,
            20,
            process=self.qemu,
            log_path=self.qemu_log,
            label=f"{self.name} QEMU",
        )
        self.serial = socket.socket(socket.AF_UNIX)
        self.serial.connect(str(self.serial_socket))
        threading.Thread(
            target=self._drain_serial, args=(self.serial,), daemon=True
        ).start()
        self.wait_for_ssh(env.boot_ready_timeout)

    def _drain_serial(self, serial: socket.socket) -> None:
        with self.serial_log.open("ab") as output:
            while True:
                try:
                    data = serial.recv(65536)
                except OSError:
                    return
                if not data:
                    return
                with self.serial_lock:
                    self.serial_bytes.extend(data)
                    overflow = len(self.serial_bytes) - MAX_SERIAL_BUFFER_BYTES
                    if overflow > 0:
                        del self.serial_bytes[:overflow]
                        self.serial_discarded += overflow
                output.write(data)
                output.flush()

    def _ssh_arguments(
        self,
        command: str,
        *,
        user: str = "root",
    ) -> list[str]:
        env = self._env()
        return [
            env.ssh,
            "-i", str(self.ssh_key),
            "-p", str(self.port),
            "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR",
            f"{user}@127.0.0.1",
            command,
        ]

    def ssh(
        self,
        command: str,
        *,
        user: str = "root",
        timeout: int = 600,
        check: bool = True,
    ) -> str:
        result = subprocess.run(
            self._ssh_arguments(command, user=user),
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
        if check and result.returncode != 0:
            raise RuntimeError(
                f"guest command failed ({result.returncode}): "
                f"{command}\n{result.stdout}"
            )
        return result.stdout

    def execute(self, command: str, timeout: float = 600) -> tuple[int, str, str]:
        print(f"[{self.name}] {command.splitlines()[0][:160]}", flush=True)
        result = subprocess.run(
            self._ssh_arguments(command),
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
        return result.returncode, result.stdout, result.stderr

    def succeed(self, *commands: str, timeout: float = 600) -> str:
        output = ""
        for command in commands:
            status, output, error = self.execute(command, timeout=timeout)
            if status != 0:
                raise RuntimeError(
                    f"guest command failed ({status}): {command}\n"
                    + output
                    + error
                )
        return output

    def fail(self, *commands: str, timeout: float = 600) -> str:
        output = ""
        for command in commands:
            status, output, error = self.execute(command, timeout=timeout)
            if status == 0:
                raise RuntimeError(f"guest command unexpectedly succeeded: {command}")
            if status == 255:
                raise RuntimeError(
                    f"SSH transport failed while expecting guest rejection: {command}\n"
                    + output
                    + error
                )
        return output

    def wait_until_succeeds(
        self, command: str, timeout: float = 60, poll: float = 0.5
    ) -> str:
        deadline = time.monotonic() + timeout
        last = (1, "", "")
        while time.monotonic() < deadline:
            try:
                last = self.execute(command, timeout=min(30, timeout))
            except (OSError, subprocess.TimeoutExpired) as error:
                last = (1, "", str(error))
            if last[0] == 0:
                return last[1]
            time.sleep(poll)
        raise RuntimeError(
            f"guest command did not succeed within {timeout}s: {command}\n"
            + last[1]
            + last[2]
        )

    def wait_for_unit(
        self, unit: str, state: str = "active", timeout: float = 60
    ) -> None:
        self.wait_until_succeeds(
            f"systemctl is-active --quiet {unit}", timeout=timeout
        )

    def copy_to(self, source: pathlib.Path, destination: str) -> None:
        env = self._env()
        run([
            env.scp,
            "-i", str(self.ssh_key),
            "-P", str(self.port),
            "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            str(source),
            f"root@127.0.0.1:{destination}",
        ])

    def wait_for_ssh(self, timeout: int) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.qemu is not None and self.qemu.poll() is not None:
                tail = self._log_tail(self.qemu_log)
                detail = f"\n{tail}" if tail else ""
                raise RuntimeError(
                    f"{self.name} QEMU exited ({self.qemu.returncode}) while waiting for SSH{detail}"
                )
            try:
                active = self.ssh(
                    "systemctl is-active multi-user.target",
                    timeout=15,
                    check=False,
                )
                if active.strip() == "active":
                    return
            except (subprocess.TimeoutExpired, OSError):
                pass
            time.sleep(2)
        raise RuntimeError(f"timed out waiting for SSH on {self.name}")

    def reboot(self) -> None:
        env = self._env()
        before = self.ssh("cat /proc/sys/kernel/random/boot_id").strip()
        response = self.ssh("systemctl reboot", timeout=30, check=False)
        deadline = time.monotonic() + env.reboot_timeout
        while time.monotonic() < deadline:
            if self.qemu is not None and self.qemu.poll() is not None:
                tail = self._log_tail(self.qemu_log)
                detail = f"\n{tail}" if tail else ""
                raise RuntimeError(
                    f"{self.name} QEMU exited ({self.qemu.returncode}) while rebooting{detail}"
                )
            try:
                after = self.ssh(
                    "cat /proc/sys/kernel/random/boot_id",
                    timeout=15,
                ).strip()
            except (subprocess.TimeoutExpired, OSError, RuntimeError):
                # SSH commonly disconnects during a reboot. Its diagnostic
                # output must never be accepted as a new guest boot identity.
                time.sleep(2)
                continue

            if after and after != before:
                self.wait_for_ssh(env.reboot_ready_timeout)
                self.counts.reboot_cycles += 1
                return

            time.sleep(2)
        raise RuntimeError(
            f"timed out rebooting {self.name}\nreboot request output:\n{response}"
        )

    def power_cycle(self) -> None:
        response = self.ssh("systemctl poweroff", timeout=30, check=False)
        try:
            self._wait_exit(180)
        except RuntimeError as error:
            raise RuntimeError(
                f"{error}\npoweroff request output:\n{response}"
            ) from error

        self.stop_processes()
        self.start()
        self.counts.cold_boot_cycles += 1

    def _wait_exit(self, timeout: int) -> None:
        if self.qemu is None:
            raise RuntimeError(f"{self.name} has no running QEMU process")
        try:
            status = self.qemu.wait(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            raise RuntimeError(f"{self.name} did not power off") from error
        if status != 0:
            raise RuntimeError(f"{self.name} QEMU exited with {status}")

    def serial_mark(self) -> int:
        with self.serial_lock:
            return self.serial_discarded + len(self.serial_bytes)

    def serial_send(self, line: str) -> None:
        if self.serial is None:
            raise RuntimeError("serial console is disconnected")
        self.serial.sendall((line + "\n").encode())

    def serial_wait(self, text: str, mark: int, timeout: int = 900) -> str:
        needle = text.encode()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.serial_lock:
                start = max(0, mark - self.serial_discarded)
                captured = bytes(self.serial_bytes[start:])
            if needle in captured:
                return captured.decode(errors="replace")
            if self.qemu is not None and self.qemu.poll() is not None:
                tail = self._log_tail(self.qemu_log)
                detail = f"\n{tail}" if tail else ""
                raise RuntimeError(
                    f"{self.name} QEMU exited ({self.qemu.returncode}) while waiting for serial text {text!r}{detail}"
                )
            time.sleep(0.2)
        raise RuntimeError(f"timed out waiting for serial text {text!r}")

    def stop_processes(self) -> None:
        if self.serial is not None:
            self.serial.close()
            self.serial = None
        for process in (self.qemu, self.swtpm):
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=20)
        self.qemu = None
        self.swtpm = None
