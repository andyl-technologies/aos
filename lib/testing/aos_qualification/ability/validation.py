"""Cohort, manifest, provenance, predecessor, and native evaluation validation."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
from typing import Any

from ..common import canonical, digest, raw_digest, read_json
from ..nar import one
from ..scenario import (
    MANIFEST_OBJECT,
    index_manifest_artifacts,
    validate_downloaded_object,
    validate_manifest_binding,
)
from .env import (
    ASSEMBLY_MEDIA_TYPE,
    FINALIZED_SET_MEDIA_TYPE,
    IMAGE_VARIANT,
    NATIVE_ADAPTER_PACKAGE_SUBJECT_SCHEMA,
    local_artifact_id,
)


class ValidationMixin:
    """Validates ability qualification cohorts, manifests, provenance, and package outputs."""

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

    def _bind_predecessor_image(self) -> None:
        """Binds the verified predecessor bundle to its finalized server image."""

        env = self.env
        manifest_path = self.predecessor_objects.get(MANIFEST_OBJECT)
        if manifest_path is None:
            raise RuntimeError("predecessor bundle lacks its manifest envelope")
        manifest = read_json(pathlib.Path(manifest_path))
        expected = self.case["predecessor"]
        payload = validate_manifest_binding(
            manifest,
            expected_registry=expected["registry"],
            expected_release_id=expected["release_id"],
            expected_digest=expected["manifest_digest"],
            label="predecessor manifest differs from the frozen case",
            verify_payload_digest=True,
        )
        artifacts = index_manifest_artifacts(
            manifest, label="predecessor manifest repeats an artifact identity"
        )
        image = one(
            [
                entry
                for entry in payload["images"]
                if entry["system_variant"] == IMAGE_VARIANT
            ],
            "predecessor server image",
        )
        cell = one(
            [entry for entry in image["platforms"] if entry["platform"] == env.platform],
            "predecessor server x86_64 image cell",
        )
        if cell["decision"].get("state") != "artifact":
            raise RuntimeError("predecessor server image cell is not finalized")
        image_ids = cell["decision"]["artifact"]["artifact_ids"]
        if any(
            identity not in artifacts or identity not in self.predecessor_objects
            for identity in image_ids
        ):
            raise RuntimeError("predecessor image is outside its frozen object bundle")

        def cell_artifact(kind: str, suffix: str) -> dict[str, Any]:
            return one(
                [
                    artifacts[identity]
                    for identity in image_ids
                    if artifacts[identity]["kind"] == kind
                    and local_artifact_id(identity) == suffix
                ],
                f"predecessor {suffix} artifact",
            )

        def provenance(media_type: str) -> dict[str, Any]:
            return one(
                [
                    artifact
                    for artifact in artifacts.values()
                    if artifact["kind"] == "provenance"
                    and artifact["platform"] == env.platform
                    and artifact["media_type"] == media_type
                    and f"/images/{IMAGE_VARIANT}/{env.platform}/"
                    in f"/{artifact['path']}"
                    and artifact["id"] in self.predecessor_objects
                ],
                f"predecessor {media_type} provenance",
            )

        def validate_object(artifact: dict[str, Any]) -> pathlib.Path:
            return validate_downloaded_object(
                self.predecessor_objects,
                artifact,
                label="predecessor object",
            )

        qcow2 = cell_artifact("qcow2-image", "qcow2")
        uki = cell_artifact("uki", "uki-a")
        uki_b = cell_artifact("uki", "uki-b")
        metadata_artifact = cell_artifact("image-metadata", "metadata")
        assembly_artifact = provenance(ASSEMBLY_MEDIA_TYPE)
        finalized_artifact = provenance(FINALIZED_SET_MEDIA_TYPE)
        qcow2_path = validate_object(qcow2)
        uki_path = validate_object(uki)
        validate_object(uki_b)
        metadata = read_json(validate_object(metadata_artifact))
        assembly = read_json(validate_object(assembly_artifact))
        finalized = read_json(validate_object(finalized_artifact))
        assembly_digest = digest(assembly["schema_version"], assembly)
        finalized_facts = {entry["id"]: entry for entry in finalized["artifacts"]}
        files = {entry["kind"]: entry for entry in assembly["files"]}
        if (
            assembly["schema_version"] != "aos.image.unsigned-assembly/v3"
            or assembly["release_id"] != expected["release_id"]
            or assembly["platform"] != env.platform
            or assembly["system_variant"] != IMAGE_VARIANT
            or finalized["schema_version"] != "aos.image.finalized-set/v1"
            or finalized["assembly_digest"] != assembly_digest
            or finalized["platform"] != env.platform
            or finalized["system_variant"] != IMAGE_VARIANT
            or len(finalized_facts) != len(finalized["artifacts"])
            or metadata.get("schema_version") != "aos.image.metadata/v2"
            or metadata["assembly_digest"] != assembly_digest
            or metadata["release_id"] != expected["release_id"]
            or metadata["version"] != assembly["version"]
            or metadata["efi"]["normal_a"]["artifact"]["sha256"] != uki["sha256"]
            or metadata["efi"]["normal_a"]["artifact"]["size_bytes"]
            != uki["size_bytes"]
            or metadata["efi"]["normal_b"]["artifact"]["sha256"] != uki_b["sha256"]
            or metadata["efi"]["normal_b"]["artifact"]["size_bytes"]
            != uki_b["size_bytes"]
            or not {
                "host-transaction",
                "host-packages",
                "host-admission",
                "host-evaluation",
            }
            <= files.keys()
        ):
            raise RuntimeError("predecessor finalized image controls disagree")
        for local_id, kind, artifact in (
            ("qcow2", "qcow2", qcow2),
            ("uki-a", "uki-a", uki),
            ("uki-b", "uki-b", uki_b),
            ("metadata", "metadata", metadata_artifact),
        ):
            fact = finalized_facts.get(local_id, {})
            if (
                fact.get("kind") != kind
                or fact.get("sha256") != artifact["sha256"]
                or fact.get("size_bytes") != artifact["size_bytes"]
            ):
                raise RuntimeError(
                    f"predecessor finalized {local_id} differs from its manifest"
                )

        extracted = self.work / "predecessor-slot-a.initrd.zst"
        env.image.run(
            [
                env.image.OBJCOPY,
                "-O",
                "binary",
                "--only-section=.initrd",
                str(uki_path),
                str(extracted),
            ]
        )
        archive = self.work / "predecessor-slot-a.initrd.cpio"
        env.image.decode_zstd_bounded(extracted, archive)
        initrd_documents = env.native_image.archive_documents(
            env.image, archive, "initrd"
        )
        initrd_native_bundle = env.native_image.validate_bundle(
            "initrd", initrd_documents, files, env.platform
        )

        self.predecessor_image = {
            "assembly": assembly,
            "assembly_artifact": assembly_artifact,
            "finalized_artifact": finalized_artifact,
            "native_files": files,
            "initrd_native_bundle": initrd_native_bundle,
            "metadata": metadata,
            "metadata_artifact": metadata_artifact,
            "qcow2_artifact": qcow2,
            "qcow2_path": qcow2_path,
            "uki_artifact": uki,
            "uki_b_artifact": uki_b,
            "uki_path": uki_path,
            "version": payload["version"],
        }

    def _candidate_document(self, directory: str, filename: str) -> dict[str, Any]:
        """Reads source-built candidate bytes already bound to image provenance."""

        if directory not in self.candidate_documents:
            raise RuntimeError("candidate native evaluation was not authenticated")
        return self.candidate_documents[directory][filename]

    def _prepare_candidate_evaluations(self) -> None:
        """Admits baseline image bytes and independently executor-authorized sources."""

        env = self.env
        if not isinstance(env.runtime_companions, list) or not env.runtime_companions:
            raise RuntimeError("native scenario lacks an evaluated candidate bundle")
        declarations = {}
        evaluation_boot_inputs = {}
        for cohort in env.qualification_cohorts:
            for field in ("selectedEvaluation", "adoptionEvaluation"):
                locator = cohort[field]["locator"]
                boot_input = cohort["execution"]["bootInput"]
                if evaluation_boot_inputs.setdefault(locator, boot_input) != boot_input:
                    raise RuntimeError(
                        "one evaluation is bound to conflicting signed image roles"
                    )
        fixture_inventory = None
        expected_evaluations = {
            cohort["id"]: {
                "selected_evaluation": cohort["selectedEvaluation"],
                "adoption_evaluation": cohort["adoptionEvaluation"],
            }
            for cohort in env.qualification_cohorts
        }
        if expected_evaluations:
            fixture_inventory = env.native_custody.verify_fixture_inputs(
                read_json(env.scenario_registry),
                self.request,
                {
                    "archive": env.fixture_archive,
                    "inventory": pathlib.Path(
                        os.environ["AOS_QUALIFICATION_FIXTURE_INVENTORY"]
                    ),
                    "evaluations": pathlib.Path(
                        os.environ["AOS_QUALIFICATION_FIXTURE_EVALUATIONS"]
                    ),
                },
                expected_evaluations,
                env.nar.canonical_sha256,
            )
        for context in expected_evaluations.values():
            for evaluation in context.values():
                previous = declarations.setdefault(evaluation["locator"], evaluation)
                if previous != evaluation:
                    raise RuntimeError("native cohorts disagree on one evaluation's custody")
        self.fixture_inventory = fixture_inventory
        self.candidate_document_bytes = {}
        self.candidate_documents = {}
        self.candidate_native_bundles = {}
        self.candidate_evaluation_digests = {}
        verified_roots: set[str] = set()
        for binding in env.runtime_companions:
            if not isinstance(binding, dict) or set(binding) != {"evaluation"}:
                raise RuntimeError(
                    "native candidate evaluation binding has unexpected fields"
                )
            evaluation = binding["evaluation"]
            if env.native_image.store_root(evaluation) != evaluation:
                raise RuntimeError(
                    "candidate native evaluation is not one immutable store root"
                )
            if evaluation in self.candidate_documents:
                continue
            selected = declarations.get(
                evaluation,
                {
                    "role": "candidate-baseline",
                    "locator": evaluation,
                    "scenario_sources": [],
                },
            )
            if declarations and evaluation not in declarations:
                raise RuntimeError(
                    "candidate bundle is outside the authored cohort population"
                )
            documents = {}
            physical_roots = {evaluation}
            for filename in [*env.native_image.BUNDLE_FILES, "installed.json"]:
                path = (pathlib.Path(evaluation) / filename).resolve(strict=True)
                physical_roots.add(env.native_image.store_root(str(path)))
                if not path.is_file() or path.stat().st_size > 16 * 1024 * 1024:
                    raise RuntimeError(
                        "candidate native document is not a bounded immutable file"
                    )
                documents[filename] = path.read_bytes()
            predecessor = evaluation_boot_inputs.get(evaluation) == "predecessor-image"
            baseline_files = (
                self.predecessor_image["native_files"]
                if predecessor
                else self.native_files
            )
            baseline_bundle = (
                self.predecessor_image["initrd_native_bundle"]
                if predecessor
                else self.initrd_native_bundle
            )
            if selected["role"] == "candidate-baseline":
                native = env.native_image.validate_bundle(
                    "host", documents, baseline_files, env.platform
                )
            else:
                if fixture_inventory is None:
                    raise RuntimeError(
                        "scenario native evaluation lacks its original executor inventory"
                    )
                native = env.native_image.validate_documents(
                    "host", documents, env.platform
                )
                env.native_custody.verify_admission(
                    native["admission"], fixture_inventory
                )
                physical_roots.update(native["roots"])
                physical_roots.update(
                    env.native_image.store_root(source)
                    for source in selected["scenario_sources"]
                )
                env.native_custody.verify_realized_roots(
                    physical_roots - verified_roots,
                    fixture_inventory,
                    env.image.NIX_STORE,
                    env.nar.canonical_sha256,
                )
                verified_roots.update(physical_roots)
                descriptor = native["evaluation"]
                baseline_library = baseline_bundle["evaluation"]
                if (
                    descriptor["library"] != baseline_library["library"]
                    or descriptor["libraryNarHash"] != baseline_library["libraryNarHash"]
                ):
                    raise RuntimeError(
                        "scenario evaluator library differs from its exact signed boot baseline"
                    )
                sources = descriptor["configuration"] + descriptor.get(
                    "runtimeConfiguration", []
                )
                positions = []
                for source in selected["scenario_sources"]:
                    if sources.count(source) != 1:
                        raise RuntimeError(
                            "scenario descriptor omits or repeats an authored source"
                        )
                    positions.append(sources.index(source))
                if positions != sorted(positions):
                    raise RuntimeError(
                        "scenario descriptor reorders its authored sources"
                    )
                aos = os.environ["AOS_QUALIFICATION_EVALUATOR"]
                evaluator_root = env.native_image.store_root(aos)
                env.native_custody.verify_realized_roots(
                    {evaluator_root} - verified_roots,
                    fixture_inventory,
                    env.image.NIX_STORE,
                    env.nar.canonical_sha256,
                )
                verified_roots.add(evaluator_root)
                replay = json.loads(
                    env.image.run(
                        [
                            aos,
                            "ability",
                            "evaluate",
                            str(pathlib.Path(evaluation) / "evaluation.json"),
                            "--nix-store",
                            env.image.NIX_STORE,
                        ]
                    ).stdout
                )
                transaction = native["transaction"]
                if any(
                    replay.get(key) != transaction.get(key)
                    for key in (
                        "schema",
                        "scope",
                        "system",
                        "graph",
                        "artifacts",
                        "packages",
                        "retire",
                    )
                ):
                    raise RuntimeError(
                        "scenario native transaction differs from independent locked source replay"
                    )
                if not set(replay["inputs"]).issubset(transaction["inputs"]):
                    raise RuntimeError(
                        "scenario transaction omits an independently replayed source input"
                    )
            self.candidate_document_bytes[evaluation] = documents
            self.candidate_native_bundles[evaluation] = native
            self.candidate_evaluation_digests[evaluation] = raw_digest(
                {
                    "selected_evaluation": selected,
                    "documents": {
                        name: {
                            "sha256": "sha256:" + hashlib.sha256(contents).hexdigest(),
                            "size_bytes": len(contents),
                        }
                        for name, contents in sorted(documents.items())
                    },
                }
            )
            self.candidate_documents[evaluation] = {
                name: json.loads(contents)
                for name, contents in documents.items()
                if name.endswith(".json")
            }
            self.candidate_evaluations[evaluation] = evaluation
        if declarations and set(self.candidate_documents) != set(declarations):
            raise RuntimeError(
                "candidate native evaluations differ from authored cohort selections"
            )
        for cohort in env.qualification_cohorts:
            selected = self.candidate_native_bundles[
                cohort["selectedEvaluation"]["locator"]
            ]["evaluation"]
            adopted = self.candidate_native_bundles[
                cohort["adoptionEvaluation"]["locator"]
            ]["evaluation"]
            env.native_custody.validate_evaluation_contexts(selected, adopted)

    def native_adapter_package_subject(self, cohort: dict[str, Any]) -> dict[str, Any]:
        """Derives operation custody from the exact signed candidate native graph."""

        env = self.env
        if self.native_operation_spec is None or self.candidate_closure is None:
            raise RuntimeError(
                "native operation subject requires a matrix and admitted candidate"
            )
        matrix_spec = cohort["matrixSpec"]
        adapters = {}
        families = matrix_spec["surface"]["families"]
        for evaluation in [cohort["selectedEvaluation"]["locator"]]:
            transaction = self._candidate_document(evaluation, "transaction.json")
            graph = transaction.get("graph")
            if not isinstance(graph, dict) or graph.get("schema") != "aos.activation.graph":
                raise RuntimeError("candidate evaluation lacks its checked native graph")
            selected_effects = env.matrix_cohort.selected_terminal_effects(
                matrix_spec, graph
            )
            grouped: dict[str, dict[str, Any]] = {}
            for effect_id, node in graph["nodes"].items():
                if effect_id not in selected_effects:
                    continue
                handler = node["handler"]
                if handler["kind"] != "process":
                    continue
                if handler["artifact"] not in self.candidate_native_bundles[evaluation]["roots"]:
                    raise RuntimeError(
                        "candidate native handler is absent from the authenticated closure"
                    )
                if not handler["executable"].startswith(handler["artifact"] + "/"):
                    raise RuntimeError(
                        "candidate native handler executable escapes its artifact"
                    )
                identity = node["identity"]
                operation = {"ability": identity[-3], "name": identity[-2]}
                scope = identity[:-4]
                group = {"operation": operation, "handler": handler, "scope": scope}
                key = hashlib.sha256(canonical(group)).hexdigest()
                grouped.setdefault(key, {"group": group, "nodes": []})["nodes"].append(
                    (effect_id, node)
                )
            for key, selected in grouped.items():
                nodes = sorted(selected["nodes"])
                first = nodes[0][1]
                input_type = first["input_type"]
                result_type = {
                    "kind": "submodule",
                    "open": False,
                    "fields": first["results"],
                }
                if any(
                    node["input_type"] != input_type
                    or node["results"] != first["results"]
                    for _, node in nodes
                ):
                    raise RuntimeError(
                        "candidate operation has conflicting native declaration types"
                    )
                group = selected["group"]
                adapter = {
                    "adapter": "operation-" + key,
                    "operation": group["operation"]
                    | {"input_type": input_type, "result_type": result_type},
                    "handler": group["handler"],
                    "scope": group["scope"],
                    "effects": [
                        {
                            "id": effect_id,
                            **{
                                name: node[name]
                                for name in (
                                    "identity",
                                    "revision",
                                    "lifetime",
                                    "dependencies",
                                )
                            },
                        }
                        for effect_id, node in nodes
                    ],
                    "actions": ["apply", "remove"],
                    "conformance_families": families,
                    "state_contract": {
                        "resource_lifetimes": sorted(
                            {node["lifetime"] for _, node in nodes}
                        ),
                        "state_format": None,
                    },
                }
                previous = adapters.setdefault(adapter["adapter"], adapter)
                if previous != adapter:
                    raise RuntimeError(
                        "candidate evaluation bundles disagree on one native operation"
                    )
            self.used_candidate_evaluations.add(evaluation)
        projected = [adapters[key] for key in sorted(adapters)]
        if projected != matrix_spec["surface"]["adapters"]:
            raise RuntimeError(
                "signed candidate operation surface differs from the qualification matrix"
            )
        return {
            "schema": NATIVE_ADAPTER_PACKAGE_SUBJECT_SCHEMA,
            "matrixSpecDigest": raw_digest(matrix_spec),
            "operations": projected,
        }

    def _cell_artifact(self, kind: str, suffix: str) -> dict[str, Any]:
        env = self.env
        artifact = one(
            [
                self.artifacts[identity]
                for identity in self.image_ids
                if self.artifacts[identity]["kind"] == kind
                and local_artifact_id(identity) == suffix
            ],
            f"{IMAGE_VARIANT}/{env.platform} {suffix} artifact",
        )
        if (
            artifact.get("platform") != env.platform
            or artifact.get("system_variant") != IMAGE_VARIANT
        ):
            raise RuntimeError(f"published image artifact {suffix} names another target")
        return artifact

    def _provenance_artifact(self, media_type: str) -> dict[str, Any]:
        env = self.env
        artifact = one(
            [
                value
                for value in self.artifacts.values()
                if value["kind"] == "provenance"
                and value["platform"] == env.platform
                and value["media_type"] == media_type
                and f"/images/{IMAGE_VARIANT}/{env.platform}/" in f"/{value['path']}"
            ],
            f"{IMAGE_VARIANT}/{env.platform} {media_type} provenance",
        )
        if artifact["id"] not in self.case["subjects"] or artifact["id"] not in self.objects:
            raise RuntimeError("image provenance is outside the release-scoped case")
        return artifact

    def _validate_object(self, artifact: dict[str, Any]) -> None:
        validate_downloaded_object(self.objects, artifact)

    def _validate_image_controls(self) -> None:
        env = self.env
        if (
            self.assembly["schema_version"] != "aos.image.unsigned-assembly/v3"
            or self.assembly["release_id"] != self.request["release_id"]
            or self.assembly["platform"] != env.platform
            or self.assembly["system_variant"] != IMAGE_VARIANT
        ):
            raise RuntimeError("unsigned image assembly lacks the native deployment inputs")
        assembly_digest = digest(self.assembly["schema_version"], self.assembly)
        if (
            self.finalized["schema_version"] != "aos.image.finalized-set/v1"
            or self.finalized["assembly_digest"] != assembly_digest
            or self.finalized["platform"] != env.platform
            or self.finalized["system_variant"] != IMAGE_VARIANT
            or self.metadata.get("schema_version") != "aos.image.metadata/v2"
            or self.metadata["assembly_digest"] != assembly_digest
            or self.metadata["release_id"] != self.request["release_id"]
            or self.metadata["version"] != self.assembly["version"]
            or self.metadata["platform"] != env.platform
            or self.metadata["system_variant"] != IMAGE_VARIANT
        ):
            raise RuntimeError("finalized image controls differ from their exact assembly")

        finalized = {entry["id"]: entry for entry in self.finalized["artifacts"]}
        if len(finalized) != len(self.finalized["artifacts"]):
            raise RuntimeError("finalized image set repeats an artifact identity")
        for local_id, kind, artifact in (
            ("qcow2", "qcow2", self.qcow2_artifact),
            ("uki-a", "uki-a", self.uki_artifact),
            ("uki-b", "uki-b", self.uki_b_artifact),
            ("metadata", "metadata", self.metadata_artifact),
        ):
            fact = finalized[local_id]
            if (
                fact["kind"] != kind
                or fact["sha256"] != artifact["sha256"]
                or fact["size_bytes"] != artifact["size_bytes"]
            ):
                raise RuntimeError(f"finalized {local_id} fact differs from the manifest")

        metadata_uki = self.metadata["efi"]["normal_a"]["artifact"]
        metadata_uki_b = self.metadata["efi"]["normal_b"]["artifact"]
        if (
            metadata_uki["sha256"] != self.uki_artifact["sha256"]
            or metadata_uki["size_bytes"] != self.uki_artifact["size_bytes"]
            or metadata_uki_b["sha256"] != self.uki_b_artifact["sha256"]
            or metadata_uki_b["size_bytes"] != self.uki_b_artifact["size_bytes"]
        ):
            raise RuntimeError("image metadata differs from the published slot UKIs")
        self.initrd_contract = self.assembly["initrd_contract"]
        self.native_files = {entry["kind"]: entry for entry in self.assembly["files"]}
        required = {"initrd", "initrd-contract"}
        required.update(
            f"{stage}-{purpose}"
            for stage in ("initrd", "host")
            for purpose in env.native_image.BUNDLE_FILES.values()
        )
        required.add("host-installed")
        if (
            len(self.native_files) != len(self.assembly["files"])
            or not required <= self.native_files.keys()
        ):
            raise RuntimeError(
                "native image assembly repeats or omits a deployment input"
            )
        if (
            self.initrd_contract["schema_version"] != "aos.boot.initrd-stage-contract/v1"
            or self.native_files["initrd"]["sha256"]
            != self.initrd_contract["artifact"]["sha256"]
        ):
            raise RuntimeError("unsigned initrd provenance differs from its stage contract")

        extracted = self.work / "published-slot-a.initrd.zst"
        env.image.run(
            [
                env.image.OBJCOPY,
                "-O",
                "binary",
                "--only-section=.initrd",
                str(self.uki_path),
                str(extracted),
            ]
        )
        archive = self.work / "published-slot-a.initrd.cpio"
        env.image.decode_zstd_bounded(extracted, archive)
        documents = env.native_image.archive_documents(env.image, archive, "initrd")
        self.initrd_native_bundle = env.native_image.validate_bundle(
            "initrd", documents, self.native_files, env.platform
        )

    def _bind_published_package_outputs(self) -> None:
        env = self.env
        package = one(
            [entry for entry in self.payload["packages"] if entry["name"] == "aos"],
            "published aos package",
        )
        cell = one(
            [entry for entry in package["platforms"] if entry["platform"] == env.platform],
            "published aos x86_64 package cell",
        )
        if cell["decision"].get("state") != "artifact":
            raise RuntimeError("published aos package cell is not an artifact")
        package_ids = cell["decision"]["artifact"]["artifact_ids"]
        if any(
            identity not in self.case["subjects"]
            or identity not in self.artifacts
            or identity not in self.objects
            for identity in package_ids
        ):
            raise RuntimeError("published aos outputs are outside the release-scoped case")
        direct = [self.artifacts[identity] for identity in package_ids]
        if any(
            artifact.get("kind") != "package-nar"
            or artifact.get("platform") != env.platform
            for artifact in direct
        ):
            raise RuntimeError("published aos cell contains a non-NAR output")
        outputs = {artifact.get("output"): artifact for artifact in direct}
        if len(outputs) != len(direct) or None in outputs:
            raise RuntimeError("published aos package repeats or omits an output name")
        required = {"out", "apm", "apr", "packageRuntime"}
        if not required <= outputs.keys():
            raise RuntimeError("published aos package lacks a required command output")
        self.package_outputs = {name: outputs[name] for name in sorted(required)}
        root_ids = [artifact["id"] for artifact in self.package_outputs.values()]
        roots = [artifact["store_path"] for artifact in self.package_outputs.values()]
        closure = env.nar.NarClosure(
            self.artifacts,
            self.objects,
            env.image.NIX_STORE,
            env.image.ZSTD,
            self.work / "candidate-nix-store",
            self._validate_object,
        )
        closure.resolve(root_ids)
        closure.import_roots(roots)
        closure.export(roots, self.candidate_export)
        apr_path = self.package_outputs["apr"]["store_path"]
        if apr_path not in closure.initially_absent:
            raise RuntimeError("candidate apr was present before isolated import")
        self.candidate_closure = closure
