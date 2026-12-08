"""Top-level ability qualification scenario orchestrator."""

from __future__ import annotations

import pathlib
import time
from typing import Any

from ..common import read_json
from ..scenario import generate_ed25519_keypair, utc_timestamp
from .env import AbilityEnv
from .guest import GuestMixin
from .machine import PublishedImageMachine
from .reporting import ReportingMixin
from .validation import ValidationMixin


class Scenario(ValidationMixin, GuestMixin, ReportingMixin):
    """Validates release bindings, executes the fleet body, and reports it."""

    default_env: AbilityEnv | None = None

    def __init__(self, env: AbilityEnv | None = None) -> None:
        resolved_env = env or self.default_env or AbilityEnv.from_environ()
        self.env = resolved_env
        self.request = read_json(resolved_env.request)
        self.case = self.request["qualification_case"]
        self.objects: dict[str, str] = read_json(resolved_env.objects)
        self.predecessor_objects: dict[str, str] = read_json(
            resolved_env.predecessor_objects
        )
        self.started = time.time()
        self.started_at = utc_timestamp(self.started)
        self.machine: PublishedImageMachine | None = None
        self.boot_assertions = 0
        self.boot_ids: set[str] = set()
        self.rollout_boot_ids: dict[str, set[str]] = {
            "candidate": set(),
            "predecessor": set(),
        }
        self.handoff_assertions = 0
        self.handoff_boot_ids: set[str] = set()
        self.candidate_closure: Any | None = None
        self.candidate_evaluations: dict[str, str] = {}
        self.used_candidate_evaluations: set[str] = set()
        self.guest_initially_absent: list[str] = []
        self.total_warm_reboots = 0
        self.total_hard_power_cycles = 0
        self.total_metadata_free_reboots = 0
        self.fixture_namespace: dict[str, Any] = {}
        self.fixture_namespaces: dict[str, dict[str, Any]] = {}
        self.native_operation_spec = (
            read_json(resolved_env.native_operation_spec_path)
            if resolved_env.native_operation_spec_path is not None
            else None
        )

        self.work = resolved_env.root / "ability-work"
        self.work.mkdir()
        self.candidate_export = self.work / "candidate-tools.export"
        self.key = self.work / "ssh-key"
        public_key = generate_ed25519_keypair(resolved_env.image.SSH_KEYGEN, self.key)
        self.host_config = self.work / "host.nix"
        self.host_config.write_text(self._host_config(public_key), encoding="utf-8")

    @staticmethod
    def _host_config(public_key: str) -> str:
        return f'''{{ ... }}: {{
  aos.roles.server.enable = true;
  aos.services.ssh.enable = true;
  aos.services.ssh.permitRootLogin = "prohibit-password";
  aos.networking.hostName = "ability-qualification";
  environment.etc."ssh/authorized_keys/root".text = "{public_key}";
}}
'''

    def run(self) -> None:
        env = self.env
        guest_kernel_release: str | None = None
        try:
            self.validate_inputs()
            cohorts = env.qualification_cohorts
            execution_units = [
                (cohort, cell_id)
                for cohort in cohorts
                for cell_id in (
                    cohort["qualifiedCells"]
                    if cohort["report"]["kind"] == "matrix"
                    else [None]
                )
            ]
            for index, (cohort, cell_id) in enumerate(execution_units):
                execution = cohort["execution"]
                uses_predecessor = execution["bootInput"] == "predecessor-image"
                image_path = (
                    self.predecessor_image["qcow2_path"]
                    if uses_predecessor
                    else self.qcow2_path
                )
                machine = PublishedImageMachine(
                    f"ability-{cohort['id']}-{index}",
                    image_path,
                    self.host_config,
                    self.key,
                    env.image.Counts(),
                    scenario=self,
                )
                if uses_predecessor:
                    machine.expect_published_image("predecessor")
                if execution["fixtureRole"] is not None:
                    machine.rollout_branch = execution["fixtureRole"]
                self.machine = machine
                try:
                    self.enroll(machine)
                    self.import_candidate_tools(machine)
                    self.bind_native_guest_tools(machine)
                    self.import_fixture(machine, cohort)
                    namespace = self.execute_fixture(
                        machine,
                        pathlib.Path(cohort["script"]),
                        [cell_id] if cell_id is not None else None,
                    )
                    if cell_id is None:
                        self.fixture_namespaces[cohort["id"]] = namespace
                    else:
                        self._merge_cell_execution(
                            cohort["id"], cell_id, namespace, f"{cohort['id']}/{index}"
                        )
                    self.assert_running_published_boot(machine)
                    observed_kernel = machine.ssh("uname -r").strip()
                    if execution["recordsGuestKernel"]:
                        if guest_kernel_release is None:
                            guest_kernel_release = observed_kernel
                        elif guest_kernel_release != observed_kernel:
                            raise RuntimeError(
                                "qualification cohorts observed different guest kernels"
                            )
                    self.total_warm_reboots += machine.counts.reboot_cycles
                    self.total_hard_power_cycles += machine.hard_power_cycles
                    self.total_metadata_free_reboots += machine.metadata_free_reboots
                finally:
                    machine.stop_processes()
            if self.native_operation_spec is not None:
                for cohort in cohorts:
                    self.native_adapter_package_subject(cohort)
            if self.used_candidate_evaluations != set(self.candidate_evaluations):
                raise RuntimeError(
                    "production cohorts did not exercise every candidate runtime companion"
                )
        finally:
            if self.machine is not None and self.machine.qemu is not None:
                # Cleanup exceptions propagate, so an unclosed VM cannot leave
                # a successful report behind.
                self.machine.stop_processes()
        if guest_kernel_release is None:
            raise RuntimeError("ability scenario completed without a report")
        env.report.write_bytes(self.build_report(guest_kernel_release))
