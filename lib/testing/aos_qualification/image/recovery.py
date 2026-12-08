"""Recovery package binding verification and recovery media assembly."""

from __future__ import annotations

import hashlib
import os
import pathlib
import stat
import subprocess
from typing import Any

from ..common import hash_file, run
from ..nar import one
from .archives import decode_zstd_bounded, read_newc_entries
from .env import object_with_suffix


class RecoveryMixin:
    """Verifies aos-recovery package bindings and builds removable recovery media."""

    def _validate_recovery_subjects(self, manifest: dict[str, Any]) -> None:
        payload = manifest["payload"]
        package = one(
            [entry for entry in payload["packages"] if entry["name"] == "aos-recovery"],
            "aos-recovery package entry",
        )
        package_cell = one(
            [entry for entry in package["platforms"] if entry["platform"] == self.env.platform],
            "aos-recovery package cell",
        )
        image = one(
            [
                entry
                for entry in payload["images"]
                if entry["system_variant"] == self.image_variant
            ],
            "bound image entry",
        )
        image_cell = one(
            [entry for entry in image["platforms"] if entry["platform"] == self.env.platform],
            "bound image cell",
        )
        if (
            package_cell["decision"].get("state") != "artifact"
            or image_cell["decision"].get("state") != "artifact"
        ):
            raise RuntimeError("recovery package or server image cell is not an artifact")
        expected = sorted(
            set(package_cell["decision"]["artifact"]["artifact_ids"])
            | set(image_cell["decision"]["artifact"]["artifact_ids"])
        )
        if expected != self.case["subjects"]:
            raise RuntimeError("recovery package subjects differ from package and image cells")

    def verify_recovery_package_binding(self) -> None:
        if not self.package_mode:
            return
        for generation, manifest, objects in (
            ("candidate", self.candidate_manifest, self.objects),
            ("predecessor", self.predecessor_manifest, self.predecessor_objects),
        ):
            self._verify_recovery_generation(generation, manifest, objects)

    def _verify_recovery_generation(
        self,
        generation: str,
        manifest: dict[str, Any],
        objects: dict[str, str],
    ) -> None:
        payload = manifest["payload"]
        artifacts = {artifact["id"]: artifact for artifact in payload["artifacts"]}
        package = one(
            [entry for entry in payload["packages"] if entry["name"] == "aos-recovery"],
            f"{generation} aos-recovery package entry",
        )
        package_cell = one(
            [entry for entry in package["platforms"] if entry["platform"] == self.env.platform],
            f"{generation} aos-recovery package cell",
        )
        package_ids = package_cell["decision"]["artifact"]["artifact_ids"]
        output = one(
            [
                artifacts[identity]
                for identity in package_ids
                if artifacts[identity].get("output") == "out"
            ],
            f"{generation} aos-recovery primary output",
        )
        if (
            output.get("kind") != "package-nar"
            or output.get("compression") != "zstd"
            or output.get("output") != "out"
            or not output.get("derivation")
            or not output.get("nar_hash")
        ):
            raise RuntimeError(f"{generation} recovery output is not a compressed package NAR")
        store_path = output.get("store_path")
        if not isinstance(store_path, str) or not store_path.startswith("/nix/store/"):
            raise RuntimeError(f"{generation} recovery output lacks its store identity")

        restored = self.work / f"{generation}-aos-recovery-output"
        decoder = subprocess.Popen(
            [self.env.zstd, "-q", "-d", "-c", objects[output["id"]]],
            stdout=subprocess.PIPE,
        )
        if decoder.stdout is None:
            raise RuntimeError("zstd decoder did not expose the package NAR")
        restore = subprocess.run(
            [self.env.nix_store, "--restore", str(restored)],
            stdin=decoder.stdout,
            check=False,
        )
        decoder.stdout.close()
        if restore.returncode != 0 or decoder.wait() != 0:
            raise RuntimeError(f"failed to restore {generation} recovery package NAR")
        dump = subprocess.Popen(
            [self.env.nix_store, "--dump", str(restored)], stdout=subprocess.PIPE
        )
        if dump.stdout is None:
            raise RuntimeError("nix-store dump did not expose the restored package NAR")
        nar_hash = hashlib.sha256()
        while block := dump.stdout.read(8 * 1024 * 1024):
            nar_hash.update(block)
        if dump.wait() != 0 or "sha256:" + nar_hash.hexdigest() != output["nar_hash"]:
            raise RuntimeError(f"{generation} restored recovery NAR differs from its identity")
        expected_binary = restored / "bin/aos-recovery"
        if not expected_binary.is_file() or not os.access(expected_binary, os.X_OK):
            raise RuntimeError(f"{generation} recovery output lacks its executable")

        image = one(
            [
                entry
                for entry in payload["images"]
                if entry["system_variant"] == self.image_variant
            ],
            f"{generation} bound image entry",
        )
        image_cell = one(
            [entry for entry in image["platforms"] if entry["platform"] == self.env.platform],
            f"{generation} bound image cell",
        )
        image_ids = image_cell["decision"]["artifact"]["artifact_ids"]
        for slot in ("a", "b"):
            local_id = f"recovery-uki-{slot}"
            uki = one(
                [
                    artifacts[identity]
                    for identity in image_ids
                    if artifacts[identity]["kind"] == "recovery-uki"
                    and identity.rsplit("/", 1)[-1] == local_id
                ],
                f"{generation} {local_id}",
            )
            initrd = self.work / f"{generation}-{slot}.initrd.zst"
            run(
                [
                    self.env.objcopy,
                    "-O",
                    "binary",
                    "--only-section=.initrd",
                    objects[uki["id"]],
                    str(initrd),
                ]
            )
            archive = self.work / f"{generation}-{slot}.cpio"
            decode_zstd_bounded(initrd, archive, zstd_bin=self.env.zstd)
            embedded_name = store_path.removeprefix("/") + "/bin/aos-recovery"
            entries = read_newc_entries(
                archive,
                {"bin/aos-recovery", embedded_name},
            )
            link_mode, link_contents = entries["bin/aos-recovery"]
            expected_target = f"{store_path}/bin/aos-recovery"
            if not stat.S_ISLNK(link_mode) or link_contents != expected_target.encode():
                raise RuntimeError(
                    f"{generation} recovery {slot.upper()} selects another package output"
                )
            embedded_mode, embedded_contents = entries[embedded_name]
            embedded_sha256 = hashlib.sha256(embedded_contents).hexdigest()
            if (
                not stat.S_ISREG(embedded_mode)
                or embedded_mode & 0o111 == 0
                or embedded_sha256 != hash_file(expected_binary)
                or (embedded_mode & 0o7777)
                != (expected_binary.stat().st_mode & 0o7777)
            ):
                raise RuntimeError(
                    f"{generation} recovery {slot.upper()} embeds different executable bytes"
                )
            self.recovery_bindings.append(
                {
                    "generation": generation,
                    "release_id": payload["release_id"],
                    "slot": slot.upper(),
                    "package_artifact": output["id"],
                    "package_store_path": store_path,
                    "package_nar_hash": output["nar_hash"],
                    "uki_artifact": uki["id"],
                    "uki_sha256": uki["sha256"],
                    "embedded_sha256": "sha256:" + embedded_sha256,
                    "embedded_mode": format(embedded_mode & 0o7777, "04o"),
                }
            )

    def build_recovery_media(self) -> pathlib.Path:
        _, bundle = object_with_suffix(self.objects, "recovery-bundle")
        archive = self.work / "recovery.tar"
        tree = self.work / "recovery-tree"
        tree.mkdir()
        run([self.env.zstd, "-q", "-d", "-f", str(bundle), "-o", str(archive)])
        run(["tar", "-xf", str(archive), "-C", str(tree)])
        if not (tree / "aos/recovery/recovery-bundle.json").is_file():
            raise RuntimeError("published recovery bundle lacks its fixed layout")
        size = sum(path.stat().st_size for path in tree.rglob("*") if path.is_file())
        media = self.work / "recovery-media.img"
        with media.open("wb") as output:
            output.truncate(max(512 * 1024 * 1024, size * 2 + 128 * 1024 * 1024))
        run(
            [
                self.env.mke2fs,
                "-q",
                "-F",
                "-t",
                "ext4",
                "-L",
                "AOS-RECOVERY",
                "-d",
                str(tree),
                str(media),
            ]
        )
        return media
