"""Guest boot assertions, tool binding, fixture import, and execution helpers."""

from __future__ import annotations

import json
import os
import pathlib
import re
import shlex
import tomllib
from typing import Any

from ..nar import one
from ..scenario import validate_staging_hub_url
from .machine import PublishedImageMachine


class GuestMixin:
    """Manages guest boot verification, candidate tool import, and fixture execution."""

    def assert_running_published_boot(self, machine: PublishedImageMachine) -> None:
        env = self.env
        if machine.expected_image_role == "predecessor":
            image = self.predecessor_image
        else:
            image = {
                "assembly": self.assembly,
                "native_files": self.native_files,
                "metadata": self.metadata,
                "qcow2_artifact": self.qcow2_artifact,
                "uki_artifact": self.uki_artifact,
                "uki_b_artifact": self.uki_b_artifact,
            }

        boot_id = machine.ssh("cat /proc/sys/kernel/random/boot_id").strip()
        if (
            re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                boot_id,
            )
            is None
        ):
            raise RuntimeError("running guest returned an invalid boot ID")

        state = json.loads(machine.ssh("cat /var/lib/profiles/image/state.json"))
        running = state["running"]
        generation = one(
            [entry for entry in state["generations"] if entry["number"] == running],
            "running image generation",
        )
        if generation["slot"] not in {"A", "B"}:
            raise RuntimeError("native ability scenario booted outside a published slot")
        uki_path = generation["uki_path"]
        if re.fullmatch(r"EFI/Linux/[A-Za-z0-9+._-]+[.]efi", uki_path) is None:
            raise RuntimeError("running image records an unsafe UKI path")
        installed = machine.ssh(
            f"sha256sum /boot/{uki_path} | cut -d ' ' -f1"
        ).strip()
        expected_uki = (
            image["uki_artifact"]
            if generation["slot"] == "A"
            else image["uki_b_artifact"]
        )
        if "sha256:" + installed != expected_uki["sha256"]:
            raise RuntimeError("running guest did not boot the exact published slot UKI")
        kernel = machine.ssh("uname -r").strip()
        if (
            kernel != image["assembly"]["kernel_release"]
            or kernel != image["metadata"]["capabilities"]["kernel_release"]
        ):
            raise RuntimeError("running kernel differs from the published image contract")
        root_hash = image["metadata"]["root"]["root_hash"]
        machine.ssh(f"grep -Eq '(^| )roothash={re.escape(root_hash)}($| )' /proc/cmdline")
        documents = {}
        for filename in [*env.native_image.BUNDLE_FILES, "installed.json"]:
            path = f"/usr/lib/aos/host/deployment/{filename}"
            contents = machine.ssh(f"cat {shlex.quote(path)}").encode()
            documents[filename] = contents
        native = env.native_image.validate_bundle(
            "host", documents, image["native_files"], env.platform
        )
        machine.native_image_bundle = native
        if machine.expected_image_role == "candidate":
            self.used_candidate_evaluations.update(self.candidate_documents)
        if machine.native_package_runtime and machine.expected_image_role == "candidate":
            self.verify_native_package_runtime_service(machine)
            self.assert_initrd_handoff(machine, boot_id)

        self.boot_ids.add(boot_id)
        self.rollout_boot_ids[machine.expected_image_role].add(boot_id)
        self.boot_assertions = len(self.boot_ids)

    def assert_initrd_handoff(self, machine: PublishedImageMachine, boot_id: str) -> None:
        """Rechecks native stage admission and durable completion without mutation."""

        if boot_id in self.handoff_boot_ids:
            return
        machine.succeed(
            "systemctl is-active --quiet aos-ability-host-receiver.service "
            "aos-ability-host-controller.service multi-user.target"
        )
        native = machine.native_image_bundle
        artifacts = native["packages"]["artifacts"]
        preparations = one(
            [artifact for artifact in artifacts if artifact["name"] == "aos-boot-preparations"],
            "admitted boot preparation package",
        )
        nix = one(
            [artifact for artifact in artifacts if artifact["name"] == "nix"],
            "admitted Nix package",
        )
        executable = preparations["path"] + "/bin/aos-boot-preparations"
        nix_store = nix["path"] + "/bin/nix-store"
        aos_bin = self.package_outputs["out"]["store_path"] + "/bin/aos"
        for bundle, state in (
            (
                "/usr/lib/aos/initrd/deployment",
                "/run/aos-boot-transaction-storage/aos/initrd-stage-journal",
            ),
            ("/usr/lib/aos/host/deployment", "/var/lib/profiles/system/deployment"),
        ):
            journal = state + "/effects.journal"
            before = machine.ssh(
                f"stat -c '%s' {journal}; sha256sum {journal} | cut -d ' ' -f1"
            )
            machine.succeed(
                f"{shlex.quote(executable)} verify-deployment --input {bundle} "
                f"--state-directory {state} --nix-store {shlex.quote(nix_store)}",
                timeout=1200,
            )
            inspection = json.loads(
                machine.ssh(
                    f"{shlex.quote(aos_bin)} ability journal {journal} --format json"
                )
            )
            if (
                inspection.get("schema") != "aos.activation.inspection"
                or inspection.get("pending") is not None
                or inspection.get("completed") is None
                or inspection.get("incompleteTailBytes") != 0
            ):
                raise RuntimeError("native boot scope lacks a complete durable deployment")
            after = machine.ssh(
                f"stat -c '%s' {journal}; sha256sum {journal} | cut -d ' ' -f1"
            )
            if before != after:
                raise RuntimeError("read-only native handoff verification changed the journal")
        self.handoff_boot_ids.add(boot_id)
        self.handoff_assertions += 1

    def bind_native_package_runtime(self, machine: PublishedImageMachine) -> None:
        """Binds and verifies the candidate runtime already owned by the image."""

        runtime_path = self.package_outputs["packageRuntime"]["store_path"]
        machine.native_package_runtime = (
            f"{runtime_path}/bin/.aos-package-runtime-unwrapped"
        )
        machine.succeed(
            f"test -x {machine.native_package_runtime} && "
            f"nix-store --verify-path {runtime_path}",
            timeout=1200,
        )

    def verify_native_package_runtime_service(
        self, machine: PublishedImageMachine
    ) -> None:
        """Requires the host controller's admitted native preparation executable."""

        artifacts = machine.native_image_bundle["packages"]["artifacts"]
        preparation = one(
            [artifact for artifact in artifacts if artifact["name"] == "aos-boot-preparations"],
            "native host boot preparation package",
        )
        machine.succeed(
            "systemctl show aos-ability-host-controller.service -p ExecStart --value | "
            f"grep -F {shlex.quote(preparation['path'] + '/bin/aos-boot-preparations')}",
            timeout=1200,
        )

    def bind_native_guest_tools(self, machine: PublishedImageMachine) -> None:
        output_tools = {"aos": "out", "apm": "apm", "apr": "apr"}
        for tool, output in output_tools.items():
            store_path = self.package_outputs[output]["store_path"]
            executable = f"{store_path}/bin/{tool}"
            machine.succeed(
                f"test -x {executable} && nix-store --verify-path {store_path}",
                timeout=1200,
            )
            machine.native_tools[tool] = executable

        self.bind_native_package_runtime(machine)

    def stage_candidate_registry(self, machine: PublishedImageMachine) -> None:
        """Pins the guest registry to the exact candidate release in staging."""

        registry_client, staging_url = validate_staging_hub_url(
            self.env.staging_hub_url, self.request["registry"]
        )

        config_path = f"/etc/apm/registries.d/{registry_client}.toml"
        source = machine.succeed(f"cat {shlex.quote(config_path)}")
        config = tomllib.loads(source)
        registry = config.get("registry", {})
        signing = registry.get("signing", {})
        if (
            registry.get("name") != registry_client
            or signing.get("required") is not True
            or not isinstance(signing.get("public_key"), str)
            or not signing["public_key"].startswith(registry_client + ":Ed25519:")
        ):
            raise RuntimeError("baked registry does not carry the required trust anchor")

        lines = source.splitlines()
        url_lines = [
            index for index, line in enumerate(lines) if line.startswith("url = ")
        ]
        channel_lines = [
            index for index, line in enumerate(lines) if line.startswith("channel = ")
        ]
        tag_lines = [
            index for index, line in enumerate(lines) if line.startswith("tag = ")
        ]
        if len(url_lines) != 1 or len(channel_lines) != 1 or tag_lines:
            raise RuntimeError(
                "baked registry does not have the expected URL and channel selector"
            )

        lines[url_lines[0]] = f"url = {json.dumps(staging_url)}"
        lines[channel_lines[0]] = f"tag = {json.dumps(self.payload['version'])}"

        overlay = self.work / f"{machine.name}-{registry_client}.toml"
        overlay.write_text("\n".join(lines) + "\n", encoding="utf-8")
        destination = f"/var/lib/apm/config/registries.d/{registry_client}.toml"
        machine.succeed("install -d -m 0755 /var/lib/apm/config/registries.d")
        machine.copy_to(overlay, destination + ".new")
        machine.succeed(
            f"set -eu; install -m 0644 {shlex.quote(destination + '.new')} "
            f"{shlex.quote(destination)}; "
            f"rm {shlex.quote(destination + '.new')}; "
            f"{machine.guest_tool('apm')} update --system "
            f"--registry {shlex.quote(registry_client)}",
            timeout=600,
        )

    def import_candidate_tools(self, machine: PublishedImageMachine) -> None:
        if self.candidate_closure is None:
            raise RuntimeError("candidate NAR closure was not validated")
        roots = sorted(
            artifact["store_path"] for artifact in self.package_outputs.values()
        )
        for store_path in roots:
            status, _, error = machine.execute(
                f"nix-store --check-validity {store_path}", timeout=120
            )
            if status == 255:
                raise RuntimeError(
                    "SSH transport failed while inspecting the guest store: " + error
                )
            if status == 1:
                self.guest_initially_absent.append(store_path)
            elif status != 0:
                raise RuntimeError(
                    f"guest store inspection failed with status {status}: {error}"
                )

        destination = "/var/lib/aos/qualification-candidate-tools.export"
        machine.succeed("install -d -m 0700 /var/lib/aos")
        machine.copy_to(self.candidate_export, destination)
        machine.succeed(f"nix-store --import < {destination}", timeout=3600)

        observed = set(
            machine.succeed(
                "nix-store --query --requisites " + " ".join(roots),
                timeout=1200,
            ).splitlines()
        )
        if observed != set(self.candidate_closure.infos):
            raise RuntimeError("guest candidate closure differs from isolated import")
        self._verify_guest_candidate_closure(machine)

    def _verify_guest_candidate_closure(
        self, machine: PublishedImageMachine
    ) -> None:
        if self.candidate_closure is None:
            raise RuntimeError("candidate NAR closure was not validated")
        paths = sorted(self.candidate_closure.infos)
        for offset in range(0, len(paths), 100):
            chunk = paths[offset : offset + 100]
            machine.succeed(
                "nix-store --verify-path " + " ".join(chunk), timeout=3600
            )
            statements = ["set -eu"]
            for store_path in chunk:
                statements.extend(
                    [
                        f"printf '%s\\n' '@@PATH {store_path}'",
                        f"nix-store --query --hash {store_path}",
                        f"nix-store --query --references {store_path}",
                        "printf '%s\\n' '@@END'",
                    ]
                )
            output = machine.succeed("\n".join(statements), timeout=1200)
            self._compare_guest_candidate_records(chunk, output)

    def _compare_guest_candidate_records(
        self, paths: list[str], output: str
    ) -> None:
        if self.candidate_closure is None:
            raise RuntimeError("candidate NAR closure was not validated")
        lines = output.splitlines()
        cursor = 0
        for store_path in paths:
            if cursor >= len(lines) or lines[cursor] != f"@@PATH {store_path}":
                raise RuntimeError("guest candidate identity output is malformed")
            cursor += 1
            if cursor >= len(lines):
                raise RuntimeError("guest candidate hash output is absent")
            observed_hash = self.env.nar.canonical_sha256(lines[cursor])
            cursor += 1
            references: list[str] = []
            while cursor < len(lines) and lines[cursor] != "@@END":
                references.append(lines[cursor])
                cursor += 1
            if cursor >= len(lines):
                raise RuntimeError("guest candidate reference output is truncated")
            cursor += 1

            info = self.candidate_closure.infos[store_path]
            if observed_hash != self.candidate_closure.imported_nar_hashes[store_path]:
                raise RuntimeError(f"guest registered another NAR hash for {store_path}")
            if tuple(sorted(references)) != tuple(sorted(info.references)):
                raise RuntimeError(f"guest registered other references for {store_path}")
        if cursor != len(lines):
            raise RuntimeError("guest candidate identity output has trailing records")

    def enroll(self, machine: PublishedImageMachine) -> None:
        machine.start()
        machine.ssh(
            "test $(od -An -tu1 -j4 -N1 "
            "/sys/firmware/efi/efivars/"
            "SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c) -eq 1"
        )
        machine.ssh("test -e /dev/tpm0 && test -e /sys/class/tpm/tpm0")
        if machine.expected_image_role == "candidate":
            self.bind_native_package_runtime(machine)
        self.assert_running_published_boot(machine)
        machine.ssh("PATH=/usr/bin:/usr/sbin:/bin:/sbin aos-sb-enroll", timeout=300)
        machine.reboot()
        machine.ssh(
            "test $(od -An -tu1 -j4 -N1 "
            "/sys/firmware/efi/efivars/"
            "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c) -eq 1"
        )
        self.assert_running_published_boot(machine)

    def import_fixture(
        self, machine: PublishedImageMachine, cohort: dict[str, Any]
    ) -> None:
        env = self.env
        destination = "/var/lib/aos/qualification-ability-fixture.export"
        machine.ssh("install -d -m 0700 /var/lib/aos")
        machine.copy_to(env.fixture_archive, destination)
        machine.succeed(f"nix-store --import < {destination}", timeout=3600)
        if cohort is not None:
            selection = cohort["adoptionEvaluation"]
            locator = selection["locator"]
            if locator not in self.candidate_native_bundles or self.fixture_inventory is None:
                raise RuntimeError(
                    "fixture adoption lacks original executor custody and replay"
                )
            driver = os.environ["AOS_QUALIFICATION_FIXTURE_DRIVER"]
            driver_root = env.native_image.store_root(driver)
            env.native_custody.verify_realized_roots(
                {driver_root},
                self.fixture_inventory,
                env.image.NIX_STORE,
                env.nar.canonical_sha256,
            )
            machine.succeed(
                f"test -x {shlex.quote(driver)} && nix-store --verify-path {shlex.quote(driver_root)}",
                timeout=1200,
            )
            command = env.native_custody.adoption_invocation(
                cohort,
                self.candidate_document_bytes,
                driver,
                env.image.NIX_STORE,
                "/var/lib/profiles/system",
            )
            machine.succeed(
                " ".join(shlex.quote(argument) for argument in command),
                timeout=1800,
            )
            machine.succeed("systemd-tmpfiles --create", timeout=600)
            self.verify_native_package_runtime_service(machine)
            return
        raise RuntimeError(
            "fixture adoption requires an exact authored native evaluation context"
        )

    def execute_fixture(
        self,
        machine: PublishedImageMachine,
        fixture_script: pathlib.Path | None = None,
        execution_cells: list[str] | None = None,
    ) -> dict[str, Any]:
        script = fixture_script if fixture_script is not None else self.env.fixture_script
        source = script.read_text(encoding="utf-8")
        namespace: dict[str, Any] = {"__name__": "__main__", "runtime": machine}
        if execution_cells is not None:
            namespace["NATIVE_EXECUTION_CELLS"] = execution_cells
        exec(compile(source, str(script), "exec"), namespace)
        self.fixture_namespace = namespace
        return namespace
