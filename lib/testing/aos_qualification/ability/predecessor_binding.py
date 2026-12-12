"""Predecessor image binding and candidate native evaluation authentication."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
from typing import Any

from ..common import digest, raw_digest, read_json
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
    local_artifact_id,
)


class PredecessorBindingMixin:
    """Binds verified predecessor images and authenticates candidate evaluations."""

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
