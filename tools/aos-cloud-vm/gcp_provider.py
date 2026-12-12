"""Google Cloud Platform CLI adapter (`gcloud`) for aos-cloud-vm."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess

from cli import fail, need, run_cmd
from plan import LaunchPlan
from providers import CloudProvider
from state import parse_iso_epoch


class GcpProvider(CloudProvider):
    """Google Cloud Platform CLI adapter (`gcloud`)."""

    def gcp(self, *args: str, capture: bool = False, check: bool = True) -> subprocess.CompletedProcess[str]:
        return run_cmd(["gcloud", "--quiet", "--project", self.o.project, *args], capture=capture, check=check)

    def gcp_json(self, *args: str) -> object:
        return json.loads(self.gcp(*args, capture=True).stdout)

    def verify_account(self) -> None:
        need("gcloud")
        actual = self.gcp("projects", "describe", self.o.project, "--format=value(projectId)", capture=True).stdout.strip()
        if actual != self.o.project:
            fail("GCP project identity mismatch")

    def delete_object(self, obj: str) -> None:
        self.gcp("storage", "rm", f"gs://{self.o.bucket}/{obj}")

    def delete_resources(self, obj_keys: tuple[str, ...]) -> None:
        if self.store.field("instance") or self.store.field("launch_token"):
            owned = self.store.field("instance") or f"{self.o.name}-{self.store.field('identity')[:12]}"
            live = self.gcp_json("compute", "instances", "list", "--zones", self.o.zone, "--filter", f"name={owned}", "--format=json")
            if len(live) > 1:
                fail("ambiguous VM cleanup lookup")
            if live:
                if live[0].get("description") != self.store.vm_owner():
                    fail("recorded VM name now belongs to another owner")
                if self.store.field("instance_id") and str(live[0].get("id", "")) != self.store.field("instance_id"):
                    fail("recorded VM was replaced")
                self.gcp("compute", "instances", "delete", owned, "--zone", self.o.zone)
            elif self.store.field("launch_phase") == "launching":
                fail("launch outcome is unresolved; retain the state and retry after the provider operation settles")
            self.store.record("instance", "")
        if self.store.field("firewall"):
            self.gcp("compute", "firewall-rules", "delete", self.store.field("firewall"))
            self.store.record("firewall", "")
        if self.o.delete_image and self.store.field("owns_image") == "true" and self.store.field("image"):
            self.gcp("compute", "images", "delete", self.store.field("image"))
            self.store.record("image", "")
        self.remove_recorded_objects(obj_keys)

    def verify_image(self, expected_desc: str) -> None:
        for _ in range(360):
            doc = self.gcp_json("compute", "images", "describe", self.store.field("image"), "--format=json")
            if doc.get("description") != expected_desc:
                fail("cloud image ownership/source identity mismatch")
            status = doc.get("status")
            if status == "READY":
                return
            if status == "PENDING":
                run_cmd(["sleep", "10"])
            else:
                fail(f"cloud image is not usable (status: {status})")
        fail("cloud image remained PENDING for one hour; retry after checking the provider operation")

    def adopt_existing_image(self, plan: LaunchPlan, expected_desc: str) -> bool:
        matches = self.gcp_json(
            "compute", "images", "list", "--no-standard-images",
            "--filter", f"name={plan.resource_name}", "--format=json",
        )
        if not matches:
            return False
        if matches[0].get("description") != expected_desc:
            fail("image name belongs to different preparation identity")
        self.store.record("image", plan.resource_name)
        self.store.record("image_owner_identity", plan.identity)
        self.store.record("owns_image", "true")
        self.verify_image(expected_desc)
        return True

    def upload_and_create_image(self, plan: LaunchPlan, expected_desc: str) -> None:
        need("tar")
        tar_path = self.store.state_dir / "disk.tar.gz"
        run_cmd(["tar", "--format=oldgnu", "--sparse", "-C", str(self.store.state_dir), "-czf", str(tar_path), "disk.raw"])
        obj = f"{plan.object_prefix}/disk.tar.gz"
        probe = self.gcp("storage", "objects", "describe", f"gs://{self.o.bucket}/{obj}", "--format=json", capture=True, check=False)
        if probe.returncode == 0:
            meta = json.loads(probe.stdout)
            actual_sha = (meta.get("metadata") or {}).get("aos-prepared-sha256") or (meta.get("custom_metadata") or {}).get("aos-prepared-sha256") or ""
            if actual_sha != self.store.field("prepared_sha256"):
                fail("existing image upload has different preparation identity")
        else:
            self.gcp(
                "storage", "cp", "--if-generation-match=0",
                "--custom-metadata", f"aos-prepared-sha256={self.store.field('prepared_sha256')}",
                str(tar_path), f"gs://{self.o.bucket}/{obj}",
            )
        self.store.record("image_object", obj)
        self.gcp(
            "compute", "images", "create", plan.resource_name, "--source-uri", f"gs://{self.o.bucket}/{obj}",
            "--guest-os-features", "UEFI_COMPATIBLE", "--architecture", "X86_64",
            "--labels", f"aos-cloud-vm={plan.identity[:63]}", "--description", expected_desc,
        )
        self.store.record("image", plan.resource_name)

    def upload_and_sign_config(self, launch_cfg: Path, sig_path: Path, obj: str) -> tuple[str, str]:
        self.gcp("storage", "cp", str(launch_cfg), f"gs://{self.o.bucket}/{obj}", capture=True)
        self.store.record("config_object", obj)
        url = self.gcp_json(
            "storage", "sign-url", f"gs://{self.o.bucket}/{obj}",
            "--duration", f"{self.o.config_url_ttl}s",
            "--impersonate-service-account", self.o.signer, "--format=json",
        )[0]["signed_url"]
        sig_url = ""
        if self.o.config_signing_key:
            self.gcp("storage", "cp", str(sig_path), f"gs://{self.o.bucket}/{obj}.sig", capture=True)
            self.store.record("signature_object", f"{obj}.sig")
            sig_url = self.gcp_json(
                "storage", "sign-url", f"gs://{self.o.bucket}/{obj}.sig",
                "--duration", f"{self.o.config_url_ttl}s",
                "--impersonate-service-account", self.o.signer, "--format=json",
            )[0]["signed_url"]
        return url, sig_url

    def reuse_existing_vm(self, plan: LaunchPlan) -> bool:
        live = self.gcp_json(
            "compute", "instances", "list", "--zones", self.o.zone,
            "--filter", f"name={plan.resource_name}", "--format=json",
        )
        if len(live) > 1:
            fail("ambiguous VM ownership lookup")
        if not live:
            return False
        inst = live[0]
        if not self.store.field("launch_token") or inst.get("description") != self.store.vm_owner():
            fail("VM name belongs to a different launch attempt")
        if self.store.field("instance_id") and str(inst.get("id", "")) != self.store.field("instance_id"):
            fail("recorded VM instance ID changed")
        sched = inst.get("scheduling") or {}
        if sched.get("provisioningModel", "STANDARD") != ("SPOT" if self.o.spot else "STANDARD"):
            fail("VM capacity differs from recorded intent")
        remote_deadline = sched.get("terminationTime") or ""
        if plan.shutdown_seconds > 0:
            if (
                not remote_deadline
                or parse_iso_epoch(remote_deadline) != int(self.store.field("deadline_epoch"))
                or sched.get("instanceTerminationAction") != "DELETE"
            ):
                fail("VM deletion deadline differs from recorded intent")
        elif remote_deadline:
            fail("VM has an unexpected deletion deadline")
        self.store.record("instance", plan.resource_name)
        self.store.record("instance_id", str(inst["id"]))
        self.store.record("launch_phase", "active")
        print(f"Owned VM already exists: {self.store.field('instance')}")
        return True

    def prepare_network(self, plan: LaunchPlan) -> dict[str, object]:
        subnet_doc = self.gcp_json(
            "compute", "networks", "subnets", "describe", self.o.subnet,
            "--region", self.o.region, "--format=json",
        )
        if str(subnet_doc.get("network", "")).rsplit("/", 1)[-1] != self.o.network:
            fail("subnet belongs to a different network")
        if not self.o.private_access and not self.store.field("firewall"):
            self.gcp(
                "compute", "firewall-rules", "create", f"{plan.resource_name}-ssh",
                "--network", self.o.network, "--direction", "INGRESS", "--action", "ALLOW",
                "--rules", "tcp:22", "--source-ranges", self.o.ssh_cidr,
                "--target-tags", plan.resource_name, "--description", f"aos.cloud-vm/v1 {plan.identity}",
            )
            self.store.record("firewall", f"{plan.resource_name}-ssh")
        network_interface = (
            f"network={self.o.network},subnet={self.o.subnet},nic-type=VIRTIO_NET"
            + (",no-address" if self.o.private_access else "")
        )
        return {"network_interface": network_interface}

    def launch_vm(self, plan: LaunchPlan, network_ctx: dict[str, object]) -> None:
        cap = (
            ["--provisioning-model", "SPOT", "--instance-termination-action", "DELETE", "--maintenance-policy", "TERMINATE"]
            if self.o.spot
            else ["--provisioning-model", "STANDARD"]
        )
        if plan.shutdown_seconds > 0:
            cap += ["--termination-time", self.store.field("deadline")]
            if not self.o.spot:
                cap += ["--instance-termination-action", "DELETE"]
        created = self.gcp_json(
            "compute", "instances", "create", plan.resource_name, "--zone", self.o.zone,
            "--machine-type", self.o.machine_type, "--image", self.store.field("image"),
            "--image-project", self.o.project, "--boot-disk-size", f"{self.o.disk_size}GB",
            "--boot-disk-auto-delete", "--network-interface", str(network_ctx["network_interface"]),
            "--tags", plan.resource_name, *cap,
            "--no-restart-on-failure", "--no-shielded-secure-boot", "--no-service-account", "--no-scopes",
            "--metadata-from-file", f"user-data={self.store.state_dir / 'user-data'}",
            "--metadata", "block-project-ssh-keys=TRUE",
            "--labels", f"aos-cloud-vm={plan.identity[:63]}", "--description", self.store.vm_owner(),
            "--format=json",
        )
        self.store.record("instance", plan.resource_name)
        self.store.record("instance_id", str(created[0]["id"]))
        self.store.record("launch_phase", "active")

    def get_vm_address(self) -> str:
        iface = self.gcp_json(
            "compute", "instances", "describe", self.store.field("instance"),
            "--zone", self.o.zone, "--format=json",
        )["networkInterfaces"][0]
        return (iface.get("accessConfigs") or [{}])[0].get("natIP") or iface.get("networkIP")
