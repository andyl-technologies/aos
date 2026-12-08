"""Matrix evidence merging and canonical scenario report assembly for ability runs."""

from __future__ import annotations

import os
import pathlib
import re
import time
from typing import Any

from ..common import canonical, raw_digest, read_json, sha256_file
from ..scenario import build_scenario_report, utc_timestamp
from .checks import check_detail


class ReportingMixin:
    """Builds canonical matrix and ability qualification scenario reports."""

    def _merge_cell_execution(
        self,
        cohort_id: str,
        cell_id: str,
        namespace: dict[str, Any],
        execution_id: str,
    ) -> None:
        """Retains a disposable guest's exact cell within its authored cohort."""

        retained = self.fixture_namespaces.setdefault(cohort_id, {})
        for name in (
            "NATIVE_ADAPTER_MATRIX_PROBES",
            "NATIVE_ADAPTER_MATRIX_COHORT_SUBJECTS",
            "NATIVE_ADAPTER_MATRIX_COHORT_EVIDENCE",
        ):
            values = namespace.get(name)
            if not isinstance(values, dict) or set(values) != {cell_id}:
                raise RuntimeError(
                    "disposable native execution submitted another cell population"
                )
            destination = retained.setdefault(name, {})
            if cell_id in destination:
                raise RuntimeError("native cohort executes a cell more than once")
            destination.update(values)
        audits = namespace.get("NATIVE_RUNTIME_AUDITS")
        self.env.matrix_cohort.runtime_evidence.validate_framework_audits(audits)
        retained.setdefault("NATIVE_RUNTIME_AUDITS_BY_EXECUTION", {})[
            execution_id
        ] = audits

    def build_matrix_report(self, guest_kernel_release: str) -> bytes:
        """Builds partial matrix evidence from the executed cohort probes."""

        env = self.env
        if self.native_operation_spec is None or env.matrix_cohort is None:
            raise RuntimeError("matrix report lacks its immutable specification")
        executions = {}
        framework_audits = {}
        package_subjects = {}
        for cohort_input in env.qualification_cohorts:
            cohort_id = cohort_input["id"]
            namespace = self.fixture_namespaces[cohort_id]
            maps = [
                namespace.get(name)
                for name in (
                    "NATIVE_ADAPTER_MATRIX_PROBES",
                    "NATIVE_ADAPTER_MATRIX_COHORT_SUBJECTS",
                    "NATIVE_ADAPTER_MATRIX_COHORT_EVIDENCE",
                )
            ]
            expected = set(cohort_input["qualifiedCells"])
            if any(
                not isinstance(values, dict) or set(values) != expected
                for values in maps
            ):
                raise RuntimeError(
                    "native cohort lacks its exact complete retained flight population"
                )
            for execution_id, audit in namespace.get(
                "NATIVE_RUNTIME_AUDITS_BY_EXECUTION", {}
            ).items():
                env.matrix_cohort.runtime_evidence.validate_framework_audits(audit)
                framework_audits[execution_id] = audit
            subject = self.native_adapter_package_subject(cohort_input)
            package_subjects[cohort_id] = subject
            executions[cohort_id] = {
                "submissions": maps[0],
                "subjects": maps[1],
                "evidence": maps[2],
                "qualification_subject": subject,
                "candidate_digest": self.candidate_evaluation_digests[
                    cohort_input["selectedEvaluation"]["locator"]
                ],
                "adoption_digest": self.candidate_evaluation_digests[
                    cohort_input["adoptionEvaluation"]["locator"]
                ],
            }

        if self._requires_predecessor_image() and (
            not self.rollout_boot_ids["candidate"]
            or not self.rollout_boot_ids["predecessor"]
        ):
            raise RuntimeError(
                "matrix predecessor input did not boot both frozen published subjects"
            )

        if not framework_audits:
            raise RuntimeError(
                "native matrix cohorts did not retain the framework audit pair"
            )
        framework_bytes = canonical(framework_audits)
        (self.work / "native-runtime-audits.json").write_bytes(framework_bytes)
        qemu_output = env.image.run([env.image.QEMU, "--version"]).stdout.splitlines()[0]
        qemu_match = re.search(r"version ([0-9][A-Za-z0-9.+_-]*)", qemu_output)
        if qemu_match is None:
            raise RuntimeError("QEMU returned an unsupported version identity")
        scenario_registry_digest = raw_digest(read_json(env.scenario_registry))
        environment = {
            "schema_version": "aos.release.native-adapter-matrix-environment/v1",
            "status": "production",
            "platform": env.platform,
            "scenario_registry_digest": scenario_registry_digest,
            "candidate_subjects_digest": self.case["subjects_digest"],
            "predecessor_manifest_digest": self.case["predecessor"]["manifest_digest"],
            "cohort": "host-resource-provider-replacement",
            "qemu": {
                "name": "qemu",
                "version": "qemu-" + qemu_match.group(1),
                "digest": sha256_file(pathlib.Path(env.image.QEMU)),
            },
            "firmware": {
                "name": "ovmf",
                "version": "edk2-ovmf",
                "digest": raw_digest(
                    {
                        "code": sha256_file(pathlib.Path(env.image.FIRMWARE_CODE)),
                        "variables": sha256_file(pathlib.Path(env.image.FIRMWARE_VARS)),
                    }
                ),
            },
            "guest_kernel": {
                "name": "guest-kernel",
                "version": guest_kernel_release,
                "digest": self.uki_artifact["sha256"],
            },
            "fault_injection_tool": {
                "name": "native-adapter-cohort-faults",
                "version": "current",
                "digest": sha256_file(env.fixture_archive),
            },
            "harness": {
                "name": "native-adapter-host-resource-cohort",
                "version": "current",
                "digest": raw_digest(
                    {
                        "fixture": sha256_file(env.fixture_archive),
                        "package-subjects": package_subjects,
                        "native-framework-audits": framework_audits,
                    }
                ),
            },
        }
        environment_digest = raw_digest(environment)
        observed_cohorts, postcondition_count = env.matrix_cohort.build_cohorts(
            self.native_operation_spec,
            executions,
            self.case["subjects_digest"],
            environment_digest,
        )
        cell_count = sum(len(cohort["cells"]) for cohort in observed_cohorts)

        finished = time.time()
        report = build_scenario_report(
            request=self.request,
            case=self.case,
            started_at=self.started_at,
            finished_at=utc_timestamp(finished),
            observed_seconds=int(finished - self.started),
            checks={
                check: {"passed": True, "detail": check_detail(check)}
                for check in self.case["checks"]
                if check != "native-adapter-matrix"
            },
            operations={
                "matrix_cells_reported": cell_count,
                "matrix_postconditions_reported": postcondition_count,
                "native_framework_checks": 6,
            },
            environment=environment,
            extra={
                "native_adapter_matrix": {
                    "schema_version": "aos.release.native-adapter-matrix-observation/v1",
                    "environment": environment,
                    "cohorts": observed_cohorts,
                },
            },
        )
        return canonical(report)

    def build_report(self, guest_kernel_release: str) -> bytes:
        env = self.env
        if self.machine is None or self.candidate_closure is None:
            raise RuntimeError("ability scenario has no executed published guest")
        machine = self.machine
        if self.native_operation_spec is not None:
            return self.build_matrix_report(guest_kernel_release)

        release_transition = self._is_release_transition()
        if release_transition:
            transition_reports = {
                cohort["id"]: cohort["report"] for cohort in env.qualification_cohorts
            }
            branch_evidence = {
                cohort_id: namespace.get(
                    transition_reports[cohort_id]["evidenceVariable"]
                )
                for cohort_id, namespace in self.fixture_namespaces.items()
            }
            if (
                set(branch_evidence) != set(transition_reports)
                or any(
                    branch_evidence[cohort_id] != report["expectedEvidence"]
                    for cohort_id, report in transition_reports.items()
                )
                or not self.rollout_boot_ids["candidate"]
                or not self.rollout_boot_ids["predecessor"]
                or self.handoff_boot_ids != self.rollout_boot_ids["candidate"]
                or self.boot_ids
                != self.rollout_boot_ids["candidate"]
                | self.rollout_boot_ids["predecessor"]
            ):
                raise RuntimeError("published release transition evidence is incomplete")
        else:
            expected_boots = (
                1 + machine.counts.reboot_cycles + machine.hard_power_cycles
            )
            if (
                self.boot_ids != self.handoff_boot_ids
                or self.boot_assertions != len(self.boot_ids)
                or self.handoff_assertions != len(self.handoff_boot_ids)
                or len(self.boot_ids) != expected_boots
            ):
                raise RuntimeError("unique boot and initrd handoff coverage is incomplete")

        details = {
            check: {"passed": True, "detail": check_detail(check)}
            for check in self.case["checks"]
        }
        qemu_version = env.image.run([env.image.QEMU, "--version"]).stdout.splitlines()[0]
        environment: dict[str, Any] = {
            "schema_version": "aos.release.ability-execution-environment/v1",
            "platform": env.platform,
            "backend": {
                "kind": "qemu",
                "machine": "q35",
                "accelerator": "kvm",
                "version": qemu_version,
            },
            "boot": {
                "kind": "systemd-boot-uki",
                "qcow2_artifact": self.qcow2_artifact["id"],
                "uki_artifact": self.uki_artifact["id"],
                "assembly_artifact": self.assembly_artifact["id"],
                "metadata_artifact": self.metadata_artifact["id"],
                "assertions": (
                    len(self.rollout_boot_ids["candidate"])
                    if release_transition
                    else self.boot_assertions
                ),
            },
            "published_tools": {
                name: artifact["id"] for name, artifact in self.package_outputs.items()
            },
            "candidate_nar_import": {
                "closure_paths": len(self.candidate_closure.infos),
                "isolated_store_initially_absent": sorted(
                    self.candidate_closure.initially_absent
                ),
                "guest_initially_absent": sorted(self.guest_initially_absent),
            },
            "fixture": {
                "kind": "authenticated-native-evaluation-bundle",
                "contract_digest": env.fixture_contract,
                "candidate_runtime": self.package_outputs["packageRuntime"]["store_path"],
                "evaluation_roots": sorted(self.candidate_evaluations.values()),
            },
            "guest_kernel_release": guest_kernel_release,
            "host_kernel_release": os.uname().release,
        }
        if release_transition:
            environment["boot"]["predecessor"] = {
                "release_id": self.case["predecessor"]["release_id"],
                "manifest_digest": self.case["predecessor"]["manifest_digest"],
                "qcow2_artifact": self.predecessor_image["qcow2_artifact"]["id"],
                "uki_artifact": self.predecessor_image["uki_artifact"]["id"],
                "assembly_artifact": self.predecessor_image["assembly_artifact"]["id"],
                "metadata_artifact": self.predecessor_image["metadata_artifact"]["id"],
                "assertions": len(self.rollout_boot_ids["predecessor"]),
            }
            environment["production_rollout"] = {
                "schema_version": "aos.release.native-image-rollout-environment/v1",
                "status": "production",
                "staging_hub_origin": env.staging_hub_url,
                "registry": self.request["registry"],
                "candidate_version": self.payload["version"],
                "branches": {
                    cohort_id: namespace[
                        transition_reports[cohort_id]["evidenceVariable"]
                    ]
                    for cohort_id, namespace in sorted(self.fixture_namespaces.items())
                },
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
                "published_boot_assertions": self.boot_assertions,
                "initrd_handoff_assertions": self.handoff_assertions,
                "warm_reboots": self.total_warm_reboots,
                "hard_power_cycles": self.total_hard_power_cycles,
                "metadata_free_reboots": self.total_metadata_free_reboots,
                "rollout_branches": (
                    len(self.fixture_namespaces) if release_transition else 0
                ),
            },
            environment=environment,
        )
        return canonical(report)
