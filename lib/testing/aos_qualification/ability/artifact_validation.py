"""Published artifact, image-control, package-output, and adapter-subject validation."""

from __future__ import annotations

import hashlib
from typing import Any

from ..common import canonical, digest, raw_digest
from ..nar import one
from ..scenario import validate_downloaded_object
from .env import (
    IMAGE_VARIANT,
    NATIVE_ADAPTER_PACKAGE_SUBJECT_SCHEMA,
    local_artifact_id,
)


class ArtifactValidationMixin:
    """Validates published image controls, package outputs, and adapter subjects."""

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
