"""Cloud provider implementations (GCP and AWS) for aos-cloud-vm."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import time

from cli import Options, fail, need, run_cmd
from plan import LaunchPlan
from state import EPHEMERAL_KEYS, StateStore, parse_iso_epoch

SCHEDULER_TERMINATE_ARN = "arn:aws:scheduler:::aws-sdk:ec2:terminateInstances"


class CloudProvider:
    """Shared base for GCP and AWS cloud CLI adapters."""

    def __init__(self, opts: Options, store: StateStore) -> None:
        self.o = opts
        self.store = store

    def remove_recorded_objects(self, keys: tuple[str, ...]) -> None:
        for key in keys:
            obj = self.store.field(key)
            if not obj:
                continue
            self.delete_object(obj)
            self.store.record(key, "")

    def delete_object(self, obj: str) -> None:
        raise NotImplementedError

    def preflight_scheduler(self, shutdown_seconds: int) -> None:
        del shutdown_seconds

    def retire_launch(self) -> None:
        self.remove_recorded_objects(("config_object", "signature_object"))
        self.store.clear_fields(("instance", *EPHEMERAL_KEYS))
        self.store.remove_launch_files()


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


class AwsProvider(CloudProvider):
    """Amazon Web Services CLI adapter (`aws`)."""

    def aws(self, *args: str, capture: bool = False, check: bool = True) -> subprocess.CompletedProcess[str]:
        return run_cmd(["aws", "--region", self.o.region, "--no-cli-pager", *args], capture=capture, check=check)

    def aws_json(self, *args: str) -> object:
        return json.loads(self.aws(*args, capture=True).stdout)

    @staticmethod
    def aws_instances(doc: dict[str, object]) -> list[dict[str, object]]:
        return [inst for res in doc.get("Reservations", []) for inst in res.get("Instances", [])]

    def verify_account(self) -> None:
        need("aws")
        actual = self.aws("sts", "get-caller-identity", "--query", "Account", "--output", "text", capture=True).stdout.strip()
        if actual != self.o.account:
            fail("AWS account identity mismatch")

    def delete_object(self, obj: str) -> None:
        self.aws("s3", "rm", f"s3://{self.o.bucket}/{obj}")

    def verify_aws_instance(self, data: dict[str, object]) -> bool:
        instances = self.aws_instances(data)
        if len(instances) != 1:
            return False
        inst = instances[0]
        owner, token = self.store.field("identity"), self.store.field("launch_token")
        has_owner = any(tag.get("Key") == "aos-cloud-vm" and tag.get("Value") == owner for tag in (inst.get("Tags") or []))
        return has_owner and (token == "" or inst.get("ClientToken") == token)

    def delete_schedule(self) -> None:
        schedule = self.store.field("schedule")
        if not schedule:
            return
        res = self.aws("scheduler", "get-schedule", "--name", schedule, "--group-name", "default", capture=True, check=False)
        if res.returncode == 0:
            if json.loads(res.stdout).get("Description") != self.store.field("schedule_owner"):
                fail("scheduled deletion belongs to another launch")
            self.aws("scheduler", "delete-schedule", "--name", schedule, "--group-name", "default")
        elif "ResourceNotFoundException" not in res.stderr:
            fail("cannot verify recorded deletion schedule")
        self.store.record("schedule", "")

    def retire_launch(self) -> None:
        self.delete_schedule()
        super().retire_launch()

    def delete_resources(self, obj_keys: tuple[str, ...]) -> None:
        if not self.store.field("instance") and self.store.field("launch_token"):
            live = self.aws_json("ec2", "describe-instances", "--filters", f"Name=client-token,Values={self.store.field('launch_token')}")
            instances = self.aws_instances(live)
            if instances:
                if not self.verify_aws_instance(live):
                    fail("AWS launch-token cleanup found unexpected ownership")
                self.store.record("instance", instances[0]["InstanceId"])
            elif self.store.field("launch_phase") == "launching":
                fail("AWS launch outcome is unresolved; retain the token and retry cleanup after it becomes visible")
        if self.store.field("instance"):
            inst_id = self.store.field("instance")
            res = self.aws("ec2", "describe-instances", "--instance-ids", inst_id, capture=True, check=False)
            if res.returncode == 0:
                live = json.loads(res.stdout)
                if not self.verify_aws_instance(live):
                    fail("recorded AWS instance ownership changed")
                if live["Reservations"][0]["Instances"][0]["State"]["Name"] != "terminated":
                    self.aws("ec2", "terminate-instances", "--instance-ids", inst_id, capture=True)
                    self.aws("ec2", "wait", "instance-terminated", "--instance-ids", inst_id)
            else:
                if "InvalidInstanceID.NotFound" not in res.stderr:
                    fail("cannot verify recorded AWS instance")
                if self.store.field("launch_phase") not in ("active", "terminated") and self.store.field("launch_token"):
                    fail("AWS instance creation is not yet resolved; keep the launch evidence")
            self.store.record("instance", "")
        self.delete_schedule()
        if self.store.field("owns_security_group") == "true" and self.store.field("security_group"):
            self.aws("ec2", "delete-security-group", "--group-id", self.store.field("security_group"))
            self.store.record("security_group", "")
        if self.o.delete_image and self.store.field("owns_image") == "true" and self.store.field("image"):
            self.aws("ec2", "deregister-image", "--image-id", self.store.field("image"))
            self.store.record("image", "")
        if self.o.delete_image and self.store.field("import_task") and not self.store.field("snapshot"):
            self.aws("ec2", "cancel-import-task", "--import-task-id", self.store.field("import_task"), capture=True)
            self.store.record("import_task", "")
        if self.o.delete_image and self.store.field("snapshot"):
            self.aws("ec2", "delete-snapshot", "--snapshot-id", self.store.field("snapshot"))
            self.store.record("snapshot", "")
        self.remove_recorded_objects(obj_keys)

    def verify_image(self, expected_desc: str) -> None:
        actual = self.aws(
            "ec2", "describe-images", "--owners", self.o.account,
            "--image-ids", self.store.field("image"),
            "--query", "Images[0].Description", "--output", "text", capture=True,
        ).stdout.strip()
        if actual != expected_desc:
            fail("AMI ownership/source identity mismatch")

    def adopt_existing_image(self, plan: LaunchPlan, expected_desc: str) -> bool:
        images = self.aws_json(
            "ec2", "describe-images", "--owners", self.o.account,
            "--filters", f"Name=name,Values={plan.resource_name}",
        ).get("Images", [])
        if not images:
            return False
        if images[0].get("Description") != expected_desc:
            fail("AMI name belongs to different preparation identity")
        self.store.record("image", images[0]["ImageId"])
        self.store.record("image_owner_identity", plan.identity)
        self.store.record("owns_image", "true")
        self.verify_image(expected_desc)
        return True

    def upload_and_create_image(self, plan: LaunchPlan, expected_desc: str) -> None:
        obj = f"{plan.object_prefix}/disk.raw"
        self.aws("s3", "cp", str(self.store.state_dir / "disk.raw"), f"s3://{self.o.bucket}/{obj}", "--only-show-errors")
        self.store.record("image_object", obj)
        import_disk = self.store.state_dir / "import-disk.json"
        import_disk.write_text(json.dumps({"Format": "RAW", "UserBucket": {"S3Bucket": self.o.bucket, "S3Key": obj}}), encoding="utf-8")
        if not self.store.field("import_task"):
            task = self.aws(
                "ec2", "import-snapshot", "--description", expected_desc, "--client-token", plan.identity[:64],
                "--role-name", self.o.import_role, "--disk-container", f"file://{import_disk}",
                "--query", "ImportTaskId", "--output", "text", capture=True,
            ).stdout.strip()
            self.store.record("import_task", task)
        for _ in range(360):
            doc = self.aws_json("ec2", "describe-import-snapshot-tasks", "--import-task-ids", self.store.field("import_task"))
            (self.store.state_dir / "import-status.json").write_text(json.dumps(doc), encoding="utf-8")
            detail = doc["ImportSnapshotTasks"][0]["SnapshotTaskDetail"]
            status = detail.get("Status")
            if status == "completed":
                self.store.record("snapshot", detail["SnapshotId"])
                break
            if status in ("active", "pending"):
                run_cmd(["sleep", "10"])
            else:
                fail(f"snapshot import failed ({status}); inspect {self.store.state_dir / 'import-status.json'}")
        if not self.store.field("snapshot"):
            fail("snapshot import timed out; rerun image-create to resume")
        mappings = self.store.state_dir / "image-mappings.json"
        mappings.write_text(json.dumps([{"DeviceName": "/dev/sda1", "Ebs": {"SnapshotId": self.store.field("snapshot"), "VolumeType": "gp3", "DeleteOnTermination": True}}]), encoding="utf-8")
        image = self.aws(
            "ec2", "register-image", "--name", plan.resource_name, "--description", expected_desc,
            "--architecture", "arm64" if self.o.architecture == "aarch64" else self.o.architecture,
            "--virtualization-type", "hvm", "--boot-mode", "uefi", "--ena-support",
            "--root-device-name", "/dev/sda1", "--block-device-mappings", f"file://{mappings}",
            "--query", "ImageId", "--output", "text", capture=True,
        ).stdout.strip()
        self.store.record("image", image)
        self.aws("ec2", "wait", "image-available", "--image-ids", image)

    def upload_and_sign_config(self, launch_cfg: Path, sig_path: Path, obj: str) -> tuple[str, str]:
        self.aws("s3", "cp", str(launch_cfg), f"s3://{self.o.bucket}/{obj}", "--only-show-errors")
        self.store.record("config_object", obj)
        url = self.aws("s3", "presign", f"s3://{self.o.bucket}/{obj}", "--expires-in", self.o.config_url_ttl, capture=True).stdout.strip()
        sig_url = ""
        if self.o.config_signing_key:
            self.aws("s3", "cp", str(sig_path), f"s3://{self.o.bucket}/{obj}.sig", "--only-show-errors")
            self.store.record("signature_object", f"{obj}.sig")
            sig_url = self.aws("s3", "presign", f"s3://{self.o.bucket}/{obj}.sig", "--expires-in", self.o.config_url_ttl, capture=True).stdout.strip()
        return url, sig_url

    def preflight_scheduler(self, shutdown_seconds: int) -> None:
        if shutdown_seconds <= 0:
            return
        role = self.aws_json("iam", "get-role", "--role-name", self.o.scheduler_role.rsplit("/", 1)[-1]).get("Role", {})
        statements = role.get("AssumeRolePolicyDocument", {}).get("Statement", [])
        trusted = any(
            stmt.get("Effect") == "Allow"
            and "scheduler.amazonaws.com" in (svc if isinstance((svc := stmt.get("Principal", {}).get("Service")), list) else [svc])
            for stmt in statements
        )
        if role.get("Arn") != self.o.scheduler_role or not trusted:
            fail("scheduler role identity or service trust is missing")
        self.aws("scheduler", "get-schedule-group", "--name", "default", capture=True)

    def verify_schedule_doc(self, doc: dict[str, object]) -> bool:
        target = doc.get("Target") or {}
        try:
            target_input = json.loads(target.get("Input", ""))
        except (TypeError, ValueError):
            return False
        return (
            doc.get("Description") == self.store.vm_owner()
            and doc.get("State") == "ENABLED"
            and doc.get("ScheduleExpression") == f"at({self.store.field('deadline').removesuffix('Z')})"
            and doc.get("ScheduleExpressionTimezone") == "UTC"
            and (doc.get("FlexibleTimeWindow") or {}).get("Mode") == "OFF"
            and doc.get("ActionAfterCompletion") == "DELETE"
            and target.get("RoleArn") == self.o.scheduler_role
            and target.get("Arn") == SCHEDULER_TERMINATE_ARN
            and target_input == {"InstanceIds": [self.store.field("instance")]}
        )

    def ensure_schedule(self, plan: LaunchPlan) -> bool:
        if plan.shutdown_seconds <= 0:
            return True
        schedule = f"aos-{plan.identity[:20]}-{self.store.field('launch_token')}"
        self.store.record("schedule", schedule)
        self.store.record("schedule_owner", self.store.vm_owner())
        res = self.aws("scheduler", "get-schedule", "--name", schedule, "--group-name", "default", capture=True, check=False)
        if res.returncode == 0:
            return self.verify_schedule_doc(json.loads(res.stdout))
        if "ResourceNotFoundException" not in res.stderr or int(self.store.field("deadline_epoch")) <= int(time.time()):
            return False
        target_path = self.store.state_dir / "schedule-target.json"
        target_path.write_text(json.dumps({
            "Arn": SCHEDULER_TERMINATE_ARN, "RoleArn": self.o.scheduler_role,
            "Input": json.dumps({"InstanceIds": [self.store.field("instance")]}),
            "RetryPolicy": {"MaximumEventAgeInSeconds": 3600, "MaximumRetryAttempts": 10},
        }), encoding="utf-8")
        self.aws(
            "scheduler", "create-schedule", "--name", schedule, "--group-name", "default",
            "--description", self.store.vm_owner(), "--client-token", self.store.field("launch_token"),
            "--schedule-expression", f"at({self.store.field('deadline').removesuffix('Z')})",
            "--schedule-expression-timezone", "UTC", "--flexible-time-window", '{"Mode":"OFF"}',
            "--action-after-completion", "DELETE", "--target", f"file://{target_path}",
            capture=True, check=False,
        )
        verify = self.aws("scheduler", "get-schedule", "--name", schedule, "--group-name", "default", capture=True, check=False)
        return verify.returncode == 0 and self.verify_schedule_doc(json.loads(verify.stdout))

    def finish_launch(self, plan: LaunchPlan) -> None:
        if self.ensure_schedule(plan):
            self.store.record("launch_phase", "active")
            return
        if self.store.field("launch_phase") != "active":
            inst_id = self.store.field("instance")
            desc = self.aws("ec2", "describe-instances", "--instance-ids", inst_id, capture=True, check=False)
            if (
                desc.returncode == 0
                and self.verify_aws_instance(json.loads(desc.stdout))
                and self.aws("ec2", "terminate-instances", "--instance-ids", inst_id, capture=True, check=False).returncode == 0
                and self.aws("ec2", "wait", "instance-terminated", "--instance-ids", inst_id, capture=True, check=False).returncode == 0
            ):
                self.store.record("launch_phase", "terminated")
                fail("could not establish scheduled deletion; the new instance was terminated")
            fail("scheduled deletion and instance cleanup failed; keep the resource record and reconcile this instance immediately")
        fail("cannot verify the existing VM deletion schedule; its deadline was not changed")

    def reuse_existing_vm(self, plan: LaunchPlan) -> bool:
        if not self.store.field("launch_token"):
            return False
        live = self.aws_json("ec2", "describe-instances", "--filters", f"Name=client-token,Values={self.store.field('launch_token')}")
        instances = self.aws_instances(live)
        if len(instances) > 1:
            fail("ambiguous AWS launch-token lookup")
        if not instances and self.store.field("instance"):
            res = self.aws("ec2", "describe-instances", "--instance-ids", self.store.field("instance"), capture=True, check=False)
            if res.returncode != 0:
                fail("recorded AWS instance is not yet visible; retry without changing this attempt")
            live = json.loads(res.stdout)
            instances = self.aws_instances(live)
            if len(instances) != 1:
                fail("recorded AWS instance lookup is unresolved")
        if len(instances) != 1:
            return False
        if not self.verify_aws_instance(live):
            fail("AWS launch token has unexpected ownership")
        inst = instances[0]
        self.store.record("instance", inst["InstanceId"])
        state_name = inst["State"]["Name"]
        if state_name == "shutting-down":
            fail("previous VM is still terminating; retry after it is gone")
        if state_name != "terminated":
            self.finish_launch(plan)
            print(f"Owned VM already exists: {self.store.field('instance')}")
            return True
        return False

    def prepare_network(self, plan: LaunchPlan) -> dict[str, object]:
        interfaces_path = self.store.state_dir / "interfaces.json"
        vm_mappings_path = self.store.state_dir / "vm-mappings.json"
        sub = self.aws_json("ec2", "describe-subnets", "--subnet-ids", self.o.subnet)["Subnets"][0]
        if sub.get("VpcId") != self.o.network or sub.get("AvailabilityZone") != self.o.zone:
            fail("subnet does not match network/zone")
        if self.o.existing_security_group:
            vpc_id = self.aws(
                "ec2", "describe-security-groups", "--group-ids", self.o.existing_security_group,
                "--query", "SecurityGroups[0].VpcId", "--output", "text", capture=True,
            ).stdout.strip()
            if vpc_id != self.o.network:
                fail("security group belongs to another network")
            self.store.record("security_group", self.o.existing_security_group)
            self.store.record("owns_security_group", "false")
        elif not self.store.field("security_group"):
            group = self.aws(
                "ec2", "create-security-group", "--group-name", f"{plan.resource_name}-ssh",
                "--description", f"aos.cloud-vm/v1 {plan.identity}", "--vpc-id", self.o.network,
                "--query", "GroupId", "--output", "text", capture=True,
            ).stdout.strip()
            self.store.record("security_group", group)
            self.store.record("owns_security_group", "true")
            self.aws("ec2", "authorize-security-group-ingress", "--group-id", group, "--protocol", "tcp", "--port", "22", "--cidr", self.o.ssh_cidr)
        interfaces_path.write_text(json.dumps([{
            "DeviceIndex": 0, "SubnetId": self.o.subnet,
            "Groups": [self.store.field("security_group")],
            "AssociatePublicIpAddress": not self.o.private_access, "DeleteOnTermination": True,
        }]), encoding="utf-8")
        vm_mappings_path.write_text(json.dumps([{
            "DeviceName": "/dev/sda1",
            "Ebs": {"VolumeSize": int(self.o.disk_size), "VolumeType": "gp3", "DeleteOnTermination": True},
        }]), encoding="utf-8")
        return {"interfaces_path": interfaces_path, "vm_mappings_path": vm_mappings_path}

    def launch_vm(self, plan: LaunchPlan, network_ctx: dict[str, object]) -> None:
        cap = (
            ["--instance-market-options", "MarketType=spot,SpotOptions={SpotInstanceType=one-time,InstanceInterruptionBehavior=terminate}"]
            if self.o.spot
            else []
        )
        instance = self.aws(
            "ec2", "run-instances", "--image-id", self.store.field("image"), "--instance-type", self.o.machine_type,
            "--count", "1", "--client-token", self.store.field("launch_token"),
            "--placement", f"AvailabilityZone={self.o.zone}",
            "--network-interfaces", f"file://{network_ctx['interfaces_path']}",
            "--block-device-mappings", f"file://{network_ctx['vm_mappings_path']}", *cap,
            "--metadata-options", "HttpTokens=required,HttpEndpoint=enabled,HttpPutResponseHopLimit=1",
            "--tag-specifications", f"ResourceType=instance,Tags=[{{Key=aos-cloud-vm,Value={plan.identity}}}]",
            "--user-data", f"file://{self.store.state_dir / 'user-data'}",
            "--query", "Instances[0].InstanceId", "--output", "text", capture=True,
        ).stdout.strip()
        self.store.record("instance", instance)
        self.finish_launch(plan)

    def get_vm_address(self) -> str:
        inst = self.aws_json("ec2", "describe-instances", "--instance-ids", self.store.field("instance"))["Reservations"][0]["Instances"][0]
        return inst.get("PublicIpAddress") or inst.get("PrivateIpAddress")


def provider_for(opts: Options, store: StateStore) -> GcpProvider | AwsProvider:
    if opts.provider == "gcp":
        return GcpProvider(opts, store)
    return AwsProvider(opts, store)
