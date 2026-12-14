"""Cohort declaration and top-level input validation for ability qualification."""

from __future__ import annotations

import pathlib
from typing import Any

from ..common import read_json
from ..nar import one
from ..scenario import (
    MANIFEST_OBJECT,
    index_manifest_artifacts,
    validate_manifest_binding,
)
from .env import (
    ASSEMBLY_MEDIA_TYPE,
    FINALIZED_SET_MEDIA_TYPE,
    IMAGE_VARIANT,
)


class CohortValidationMixin:
    """Validates closed ability qualification cohort declarations and case bindings."""

    def _validate_cohort(self, cohort: Any) -> None:
        """Validates one closed qualification cohort declaration."""

        native_image = self.env.native_image
        expected_fields = {
            "execution",
            "id",
            "qualifiedCells",
            "report",
            "requiredInputs",
            "script",
            "setup",
            "selectedEvaluation",
            "adoptionEvaluation",
        }
        if isinstance(cohort, dict) and cohort.get("report", {}).get("kind") == "matrix":
            expected_fields |= {"matrixSpec"}
        if not isinstance(cohort, dict) or set(cohort) != expected_fields:
            raise RuntimeError("qualification cohort input is malformed")
        for selection in (cohort["selectedEvaluation"], cohort["adoptionEvaluation"]):
            if (
                not isinstance(selection, dict)
                or set(selection) != {"role", "locator", "scenario_sources"}
                or selection["role"] not in {"scenario", "candidate-baseline"}
                or not isinstance(selection["scenario_sources"], list)
                or len(selection["scenario_sources"]) > 4096
                or not all(isinstance(source, str) for source in selection["scenario_sources"])
                or len(selection["scenario_sources"]) != len(set(selection["scenario_sources"]))
                or (selection["role"] == "scenario" and not selection["scenario_sources"])
                or (selection["role"] == "candidate-baseline" and selection["scenario_sources"])
            ):
                raise RuntimeError("qualification cohort lacks its exact native evaluation source roles")
            if native_image.store_root(selection["locator"]) != selection["locator"]:
                raise RuntimeError("qualification cohort evaluation is not an exact immutable bundle root")
            for source in selection["scenario_sources"]:
                native_image.store_root(source)
        if not isinstance(cohort["id"], str) or not cohort["id"]:
            raise RuntimeError("qualification cohort lacks its identity")
        if not isinstance(cohort["script"], str) or not cohort["script"]:
            raise RuntimeError("qualification cohort lacks its fixture script")
        if not isinstance(cohort["setup"], str) or not cohort["setup"]:
            raise RuntimeError("qualification cohort lacks its setup module")
        if not isinstance(cohort["qualifiedCells"], list) or not all(
            isinstance(cell_id, str) and cell_id
            for cell_id in cohort["qualifiedCells"]
        ):
            raise RuntimeError("qualification cohort carries malformed matrix cells")

        required_inputs = cohort["requiredInputs"]
        if (
            not isinstance(required_inputs, list)
            or any(required_input != "predecessor-image" for required_input in required_inputs)
            or len(set(required_inputs)) != len(required_inputs)
        ):
            raise RuntimeError("qualification cohort carries an unsupported required input")

        execution = cohort["execution"]
        if not isinstance(execution, dict) or set(execution) != {
            "bootInput",
            "fixtureRole",
            "recordsGuestKernel",
        }:
            raise RuntimeError("qualification cohort execution is malformed")
        if execution["bootInput"] not in {"candidate-image", "predecessor-image"}:
            raise RuntimeError("qualification cohort names an unsupported boot input")
        if execution["bootInput"] == "predecessor-image" and (
            "predecessor-image" not in required_inputs
        ):
            raise RuntimeError("qualification cohort uses an undeclared boot input")
        if execution["fixtureRole"] is not None and (
            not isinstance(execution["fixtureRole"], str)
            or not execution["fixtureRole"]
        ):
            raise RuntimeError("qualification cohort carries a malformed fixture role")
        if not isinstance(execution["recordsGuestKernel"], bool):
            raise RuntimeError("qualification cohort carries a malformed kernel policy")

        report = cohort["report"]
        if not isinstance(report, dict) or report.get("kind") not in {
            "matrix",
            "ordinary",
            "release-transition",
        }:
            raise RuntimeError("qualification cohort report policy is malformed")
        if report["kind"] == "release-transition":
            if (
                set(report) != {"evidenceVariable", "expectedEvidence", "kind"}
                or not isinstance(report["evidenceVariable"], str)
                or not report["evidenceVariable"]
                or not isinstance(report["expectedEvidence"], dict)
                or set(report["expectedEvidence"]) != {"branch", "outcome", "retired"}
                or not isinstance(report["expectedEvidence"]["branch"], str)
                or not report["expectedEvidence"]["branch"]
                or not isinstance(report["expectedEvidence"]["outcome"], str)
                or not report["expectedEvidence"]["outcome"]
                or not isinstance(report["expectedEvidence"]["retired"], bool)
                or execution["fixtureRole"] is None
                or report["expectedEvidence"]["branch"] != execution["fixtureRole"]
                or execution["bootInput"] != "predecessor-image"
            ):
                raise RuntimeError("release-transition report policy is malformed")
        elif set(report) != {"kind"}:
            raise RuntimeError("qualification cohort report policy has unknown fields")

    @staticmethod
    def _requires_input(cohort: dict[str, Any], required_input: str) -> bool:
        return required_input in cohort["requiredInputs"]

    def _requires_predecessor_image(self) -> bool:
        return any(
            self._requires_input(cohort, "predecessor-image")
            for cohort in self.env.qualification_cohorts
        )

    def _is_release_transition(self) -> bool:
        cohorts = self.env.qualification_cohorts
        return bool(cohorts) and all(
            cohort["report"]["kind"] == "release-transition"
            for cohort in cohorts
        )

    def validate_inputs(self) -> None:
        env = self.env
        cohorts = env.qualification_cohorts
        if not isinstance(cohorts, list) or not cohorts:
            raise RuntimeError("qualification lacks a production cohort")
        for cohort in cohorts:
            self._validate_cohort(cohort)
        cohort_ids = [cohort["id"] for cohort in cohorts]
        if len(set(cohort_ids)) != len(cohort_ids):
            raise RuntimeError("qualification repeats a production cohort")
        report_kinds = {cohort["report"]["kind"] for cohort in cohorts}
        if self.native_operation_spec is not None and report_kinds != {"matrix"}:
            raise RuntimeError("matrix qualification carries another report policy")
        if "release-transition" in report_kinds and report_kinds != {
            "release-transition"
        }:
            raise RuntimeError("release-transition report policy is incomplete")

        if self.native_operation_spec is not None:
            declared = env.matrix_cohort.validate_qualification_spec(
                self.native_operation_spec
            )
            actual = [
                {
                    "id": cohort["id"],
                    "matrix_spec": cohort["matrixSpec"],
                    "selected_evaluation": cohort["selectedEvaluation"],
                    "adoption_evaluation": cohort["adoptionEvaluation"],
                }
                for cohort in cohorts
            ]
            if actual != declared or any(
                cohort["qualifiedCells"]
                != cohort["matrixSpec"]["applicability"]["applicable_cell_ids"]
                for cohort in cohorts
            ):
                raise RuntimeError(
                    "native execution cohorts differ from exact authored qualification"
                )

        requires_predecessor = self._requires_predecessor_image()
        if requires_predecessor and not env.staging_hub_url:
            raise RuntimeError(
                "predecessor image input lacks its authenticated staging origin"
            )
        if env.platform != "x86_64-linux" or self.request["platform"] != env.platform:
            raise RuntimeError("native ability qualification requires x86_64 Linux")
        if (
            self.case.get("schema_version") != "aos.release.qualification-case/v2"
            or self.case["id"] != f"{env.scenario_id}/release"
            or self.case["requirement_id"] != env.scenario_id
            or self.case["phase"] != "staging"
            or self.case.get("platform") is not None
            or self.case.get("target") is not None
            or self.case.get("claim") is not None
            or self.case["checks"] != env.expected_checks
        ):
            raise RuntimeError("ability case differs from the implemented native scenario")
        if self.native_operation_spec is not None:
            if (
                env.expected_checks.count("native-adapter-matrix") != 1
                or self.case.get("native_operation_spec") != self.native_operation_spec
            ):
                raise RuntimeError("matrix specification differs from the exact case")
        if requires_predecessor:
            if not self.case.get("predecessor") or not self.predecessor_objects:
                raise RuntimeError(
                    "qualification lacks its declared predecessor image input"
                )
        elif self.case.get("predecessor") is not None or self.predecessor_objects:
            raise RuntimeError(
                "qualification carries an undeclared predecessor image input"
            )

        manifest = read_json(pathlib.Path(self.objects[MANIFEST_OBJECT]))
        payload = validate_manifest_binding(
            manifest,
            expected_registry=self.request["registry"],
            expected_release_id=self.request["release_id"],
            expected_digest=self.request["manifest_digest"],
            label="release manifest differs from the executor request",
            verify_payload_digest=True,
        )
        self.manifest = manifest
        self.payload = payload
        self.artifacts = index_manifest_artifacts(manifest)

        image = one(
            [
                entry
                for entry in payload["images"]
                if entry["system_variant"] == IMAGE_VARIANT
            ],
            "server image",
        )
        cell = one(
            [entry for entry in image["platforms"] if entry["platform"] == env.platform],
            "server x86_64 image cell",
        )
        if cell["decision"].get("state") != "artifact":
            raise RuntimeError("server x86_64 image cell is not a finalized artifact")
        self.image_ids = cell["decision"]["artifact"]["artifact_ids"]
        if any(
            identity not in self.case["subjects"] or identity not in self.objects
            for identity in self.image_ids
        ):
            raise RuntimeError(
                "published server image artifacts are outside the case subjects"
            )

        self.qcow2_artifact = self._cell_artifact("qcow2-image", "qcow2")
        self.uki_artifact = self._cell_artifact("uki", "uki-a")
        self.uki_b_artifact = self._cell_artifact("uki", "uki-b")
        self.metadata_artifact = self._cell_artifact("image-metadata", "metadata")
        self.qcow2_path = pathlib.Path(self.objects[self.qcow2_artifact["id"]])
        self.uki_path = pathlib.Path(self.objects[self.uki_artifact["id"]])
        self.metadata = read_json(
            pathlib.Path(self.objects[self.metadata_artifact["id"]])
        )
        self._validate_object(self.qcow2_artifact)
        self._validate_object(self.uki_artifact)
        self._validate_object(self.uki_b_artifact)
        self._validate_object(self.metadata_artifact)

        self.assembly_artifact = self._provenance_artifact(ASSEMBLY_MEDIA_TYPE)
        self.finalized_artifact = self._provenance_artifact(FINALIZED_SET_MEDIA_TYPE)
        self.assembly = read_json(
            pathlib.Path(self.objects[self.assembly_artifact["id"]])
        )
        self.finalized = read_json(
            pathlib.Path(self.objects[self.finalized_artifact["id"]])
        )
        self._validate_object(self.assembly_artifact)
        self._validate_object(self.finalized_artifact)
        self._validate_image_controls()
        if requires_predecessor:
            self._bind_predecessor_image()
        self._bind_published_package_outputs()
        self._prepare_candidate_evaluations()

        self.boot_identity = "+".join(
            [
                self.qcow2_artifact["id"],
                self.uki_artifact["id"],
                self.assembly_artifact["id"],
            ]
        )
