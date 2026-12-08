"""Published-image QEMU machine adapter for native ability qualification."""

from __future__ import annotations

import subprocess
from typing import Any

from ..common import canonical
from ..image.vm import VirtualMachine


class PublishedImageMachine(VirtualMachine):
    """Adapts the published-image VM to the fleet test machine interface."""

    boot = "published-image"

    def __init__(self, *args: Any, scenario: Any, **kwargs: Any) -> None:
        if "env" not in kwargs and hasattr(scenario.env.image, "ENV"):
            kwargs["env"] = scenario.env.image.ENV
        super().__init__(*args, **kwargs)
        self.scenario = scenario
        self.native_tools: dict[str, str] = {}
        self.native_image_bundle: dict[str, Any] | None = None
        self.native_package_runtime = ""
        self.hard_power_cycles = 0
        self.metadata_free_reboots = 0
        self.expected_image_role = "candidate"
        self.rollout_branch = ""

    def guest_tool(self, name: str) -> str:
        try:
            return self.native_tools[name]
        except KeyError as error:
            raise RuntimeError(f"published guest tool {name!r} was not bound") from error

    def guest_package_runtime(self) -> str:
        if not self.native_package_runtime:
            raise RuntimeError("published package runtime was not bound")
        return self.native_package_runtime

    def native_evaluation_bundle(self) -> str:
        """Returns the exact bundle validated against this running published image."""

        if self.native_image_bundle is None:
            raise RuntimeError("running native image bundle was not authenticated")
        return "/usr/lib/aos/host/deployment"

    def candidate_handler_packages(
        self, packages: list[dict[str, str]]
    ) -> list[dict[str, str]]:
        """Requires native package envelopes retained by the verified image."""

        if self.native_image_bundle is None:
            raise RuntimeError("candidate package custody was not validated")
        for package in packages:
            if "abilities" in package or "deployment" not in package:
                raise RuntimeError(
                    "fleet package declaration requires its native deployment envelope"
                )
            if package["deployment"] not in self.native_image_bundle["roots"]:
                raise RuntimeError(
                    "fleet package envelope is absent from the authenticated image admission"
                )
        return packages

    def published_boot_identity(self) -> str:
        return self.scenario.boot_identity

    def expect_published_image(self, role: str) -> None:
        """Selects the exact release image expected at the next observation."""

        if role not in {"candidate", "predecessor"}:
            raise RuntimeError(f"unknown published image role {role!r}")
        self.expected_image_role = role

    def assert_published_image(self, role: str) -> None:
        """Checks that the guest runs the selected finalized image subject."""

        self.expect_published_image(role)
        self.scenario.assert_running_published_boot(self)

    def stage_published_candidate(self) -> None:
        """Pins and fetches the exact candidate from the authenticated staging Hub."""

        self.scenario.stage_candidate_registry(self)

    def assert_published_boot_contract(self, expected: str) -> tuple[str, bytes]:
        if expected != self.scenario.boot_identity:
            raise RuntimeError("fleet scenario expected another published boot identity")
        self.scenario.assert_running_published_boot(self)
        return self.scenario.boot_identity, canonical(self.scenario.initrd_contract)

    def reboot_without_metadata(self, timeout: float = 600) -> None:
        self.attach_host_config = False
        self.ssh("systemctl poweroff", timeout=30, check=False)
        self._wait_exit(int(timeout))
        self.stop_processes()
        self.start()
        self.metadata_free_reboots += 1
        self.counts.reboot_cycles += 1
        self.scenario.assert_running_published_boot(self)

    def power_cycle(self, timeout: float = 600) -> None:
        if self.qemu is None or self.qemu.poll() is not None:
            raise RuntimeError("hard power cycle requires a running QEMU process")

        previous = self.qemu
        if self.serial is not None:
            self.serial.close()
            self.serial = None
        previous.kill()
        try:
            previous.wait(timeout=min(timeout, 30))
        except subprocess.TimeoutExpired as error:
            raise RuntimeError("QEMU survived the hard power cut") from error
        self.stop_processes()
        self.start()
        self.hard_power_cycles += 1
        self.counts.cold_boot_cycles += 1
        self.scenario.assert_running_published_boot(self)
