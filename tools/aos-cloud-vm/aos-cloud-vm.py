"""Offline-verifiable GCP and AWS launcher for signed AOS Hub images.

Provider CLIs run on the operator's workstation. No ambient project, region,
network, image, or on-demand fallback is selected by this tool.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time
import uuid

USAGE = """\
Usage: bash tools/aos-cloud-vm/aos-cloud-vm.sh plan|image-create|vm-create|up|delete [options]

Required: --provider gcp|aws --name NAME --state-dir DIRECTORY
  --hub HTTPS_ORIGIN --registry NAME --release IMMUTABLE_RELEASE --package NAME
  --region REGION --zone ZONE --network NETWORK --subnet SUBNET --bucket BUCKET
  --machine-type TYPE --ssh-key PUBLIC_KEY (--ssh-cidr CIDR | --private-access)
  GCP: --project PROJECT
  AWS: --account ACCOUNT_ID --import-role ROLE_NAME

Configuration:
  --config FILE             Repeatable Nix, JSON, or TOML module input.
  --config-root DIRECTORY   Bundle the bounded source tree, preserving imports.
  --set PATH=VALUE          JSON value, otherwise literal string; last value wins.
  --set-string PATH=VALUE   Always a string. Quoted JSON path segments supported.
  --set-file PATH=FILE      Public UTF-8 file contents as a string.
  --config-signing-key KEY  Sign exact input using SSHSIG namespace aos-config.
  --config-url-ttl SECONDS  Signed download URL lifetime (default 3600).
  --url-signer ACCOUNT     GCP service account authorized to sign object URLs.

Other options:
  --spot true|false         Capacity choice (default true; no fallback).
  --shutdown-after DURATION Automatic deletion after 24h by default; never opts out.
                           Use integer s/m/h/d, from 60s through 120d.
  --scheduler-role ARN      Existing AWS Scheduler role; required for finite lifetime.
  --architecture x86_64|aarch64 (default x86_64)
  --image-state-dir DIR     Reuse the verified owned image from another launch.
  --security-group ID       Existing AWS group (required with private access).
  --delete-image            Also delete the owned image and import objects.
  --disk-size GIB           Boot volume size (default 32).
  --aos PATH               Existing aos CLI (default aos).
  --help

plan validates inputs and writes local preparation artifacts; it never changes
cloud resources. image-create imports the verified Hub disk. vm-create launches
one VM using that owned image. up performs both. delete removes only the
resources recorded in this state directory (requires --provider and --name;
other deployment options are loaded from its private resource record).

First --config is the direct operator module. Additional --config modules are
ordinary imports. Assignments use mkOverride 60: they override ordinary host
values (75) and defaults, while explicit mkForce (50) remains stronger. A
--config-root requires an image advertising aos.config-bundle/v1. Without it,
Nix inputs must be self-contained; JSON/TOML data is embedded, not evaluated
locally. SSH is configured for root public-key login with passwords disabled.
The lifetime begins with the VM launch attempt; retries never extend it.
Automatic deletion retains images, ingress rules, and import/config objects;
run delete to clean up those recorded resources. Provider timing is approximate."""

MODULE_TEMPLATE = """\
args:
let
  lib = args.lib;
  banner = BANNER;
  original = FIRST;
  required = if builtins.isFunction original then builtins.functionArgs original else {};
  proxies = builtins.mapAttrs (name: _: args.${name} or args.config._module.args.${name})
    (lib.filterAttrs (name: hasDefault: !hasDefault || builtins.hasAttr name args) required);
  host = if builtins.isFunction original then original (args // proxies) else original;
  originalConfig = host.config or (builtins.removeAttrs host [ "options" "imports" "require" "_file" "_type" "freeformType" "strict" ]);
in host // {
  imports = (host.imports or []) ++ [ ADDITIONAL ];
  config = lib.mkMerge ([ originalConfig ] ++ [ ASSIGNMENTS ] ++ [{
    aos.services.ssh.enable = lib.mkForce true;
    aos.services.ssh.passwordAuthentication = lib.mkForce false;
    aos.services.ssh.kbdInteractiveAuthentication = lib.mkForce false;
    aos.services.ssh.permitRootLogin = lib.mkForce "prohibit-password";
    environment.etc."ssh/authorized_keys/root".text = lib.mkForce KEY;
  }] ++ lib.optional (banner != "") {
    environment.etc."profile.local".text = banner;
  });
}
"""

FLAG_TO_FIELD = {
    "--provider": "provider", "--name": "name", "--state-dir": "state_dir",
    "--project": "project", "--account": "account", "--region": "region",
    "--zone": "zone", "--network": "network", "--subnet": "subnet",
    "--bucket": "bucket", "--hub": "hub", "--registry": "registry",
    "--release": "release", "--package": "package", "--machine-type": "machine_type",
    "--ssh-key": "ssh_key", "--ssh-cidr": "ssh_cidr", "--config-root": "config_root",
    "--import-role": "import_role", "--url-signer": "signer",
    "--config-signing-key": "config_signing_key", "--config-url-ttl": "config_url_ttl",
    "--image-state-dir": "image_state_dir", "--security-group": "existing_security_group",
    "--architecture": "architecture", "--disk-size": "disk_size", "--aos": "aos",
    "--spot": "spot_raw", "--shutdown-after": "shutdown_after",
    "--scheduler-role": "scheduler_role",
}
CONFIG_FLAGS = {"--config", "--set", "--set-string", "--set-file"}
DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
SCHEDULER_TERMINATE_ARN = "arn:aws:scheduler:::aws-sdk:ec2:terminateInstances"
EPHEMERAL_KEYS = (
    "instance_id", "launch_token", "launch_phase", "deadline",
    "deadline_epoch", "payload_sha256", "user_data_sha256", "config_url_expires_epoch",
)


def fail(message: str) -> None:
    print(f"aos-cloud-vm: {message}", file=sys.stderr)
    raise SystemExit(1)


def need(command: str) -> None:
    if shutil.which(command) is None:
        fail(f"required command is unavailable: {command}")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def nix_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False).replace("${", "\\${")


def write_json_atomic(path: Path, data: object) -> None:
    tmp = path.with_suffix(".new")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def parse_iso_epoch(timestamp: str) -> int:
    normalized = timestamp[:-1] + "+00:00" if timestamp.endswith("Z") else timestamp
    return int(datetime.datetime.fromisoformat(normalized).timestamp())


def parse_shutdown_after(value: str) -> int:
    if value == "never":
        return 0
    match = re.fullmatch(r"([1-9][0-9]*)([smhd])", value)
    if not match:
        fail("--shutdown-after requires integer s/m/h/d or never")
    seconds = int(match[1]) * DURATION_UNITS[match[2]]
    if not 60 <= seconds <= 120 * 86400:
        fail("--shutdown-after must be from 60s through 120d")
    return seconds


def parse_option_path(value: str) -> tuple[str, ...]:
    parts: list[str] = []
    decoder = json.JSONDecoder()
    while value:
        if value.startswith('"'):
            part, length = decoder.raw_decode(value)
            if not isinstance(part, str) or not part:
                raise ValueError("empty/invalid quoted option segment")
        else:
            match = re.match(r"[A-Za-z_][A-Za-z0-9_'-]*", value)
            if not match:
                raise ValueError("invalid option path: " + value)
            part, length = match.group(), match.end()
        parts.append(part)
        value = value[length:]
        if value:
            if not value.startswith(".") or value == ".":
                raise ValueError("invalid option path separator")
            value = value[1:]
    if not parts or len(parts) > 64:
        raise ValueError("empty or excessively deep option path")
    return tuple(parts)


@dataclass
class Options:
    provider: str = ""
    name: str = ""
    state_dir: str = ""
    project: str = ""
    account: str = ""
    region: str = ""
    zone: str = ""
    network: str = ""
    subnet: str = ""
    bucket: str = ""
    hub: str = ""
    registry: str = ""
    release: str = ""
    package: str = ""
    machine_type: str = ""
    ssh_key: str = ""
    ssh_cidr: str = ""
    config_root: str = ""
    import_role: str = ""
    signer: str = ""
    config_signing_key: str = ""
    private_access: bool = False
    image_state_dir: str = ""
    existing_security_group: str = ""
    delete_image: bool = False
    architecture: str = "x86_64"
    disk_size: str = "32"
    config_url_ttl: str = "3600"
    aos: str = "aos"
    spot_raw: str = "true"
    shutdown_after: str = "24h"
    scheduler_role: str = ""
    config_args: list[tuple[str, str]] = field(default_factory=list)

    @property
    def spot(self) -> bool:
        return self.spot_raw == "true"


def parse_cli(argv: list[str]) -> tuple[str, Options]:
    command = argv[0] if argv else "help"
    rest = argv[1:] if argv else []
    if command in ("help", "--help", "-h"):
        print(USAGE)
        raise SystemExit(0)
    if command not in ("plan", "image-create", "vm-create", "up", "delete"):
        fail(f"unknown command: {command}")

    opts = Options()
    i = 0
    while i < len(rest):
        flag = rest[i]
        if flag in ("--help", "-h"):
            print(USAGE)
            raise SystemExit(0)
        if flag == "--private-access":
            opts.private_access = True
            i += 1
            continue
        if flag == "--delete-image":
            opts.delete_image = True
            i += 1
            continue
        if i + 1 >= len(rest):
            fail(f"{flag} requires a value")
        value = rest[i + 1]
        if flag in CONFIG_FLAGS:
            opts.config_args.append((flag, value))
        elif flag in FLAG_TO_FIELD:
            setattr(opts, FLAG_TO_FIELD[flag], value)
        else:
            fail(f"unknown option: {flag}")
        i += 2
    return command, opts


class Launcher:
    """Owns state-directory persistence, provider CLI wrappers, and lifecycle steps."""

    def __init__(self, opts: Options, state_dir: Path) -> None:
        self.o = opts
        self.state_dir = state_dir
        self.state_path = state_dir / "resources.json"
        self.shutdown_seconds = 0
        self.config_mode = "literal"
        self.config_sha = ""
        self.pointer = False
        self.identity = ""
        self.resource_name = ""
        self.object_prefix = ""
        self.selection: list[str] = []

    def read_state(self) -> dict[str, object]:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def field(self, key: str) -> str:
        val = self.read_state().get(key)
        if val is None or val == "":
            return ""
        return ("true" if val else "false") if isinstance(val, bool) else str(val)

    def record(self, key: str, value: object) -> None:
        data = self.read_state()
        data[key] = value
        write_json_atomic(self.state_path, data)

    def clear_fields(self, keys: tuple[str, ...]) -> None:
        data = self.read_state()
        for key in keys:
            data[key] = ""
        write_json_atomic(self.state_path, data)

    def run_cmd(self, argv: list[str], *, capture: bool = False, check: bool = True) -> subprocess.CompletedProcess[str]:
        res = subprocess.run(
            argv, text=True,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
        )
        if check and res.returncode != 0:
            if capture and res.stderr:
                sys.stderr.write(res.stderr)
            raise SystemExit(res.returncode)
        return res

    def gcp(self, *args: str, capture: bool = False, check: bool = True) -> subprocess.CompletedProcess[str]:
        return self.run_cmd(["gcloud", "--quiet", "--project", self.o.project, *args], capture=capture, check=check)

    def aws(self, *args: str, capture: bool = False, check: bool = True) -> subprocess.CompletedProcess[str]:
        return self.run_cmd(["aws", "--region", self.o.region, "--no-cli-pager", *args], capture=capture, check=check)

    def gcp_json(self, *args: str) -> object:
        return json.loads(self.gcp(*args, capture=True).stdout)

    def aws_json(self, *args: str) -> object:
        return json.loads(self.aws(*args, capture=True).stdout)

    def aws_instances(self, doc: dict[str, object]) -> list[dict[str, object]]:
        return [inst for res in doc.get("Reservations", []) for inst in res.get("Instances", [])]

    def vm_owner(self) -> str:
        token = self.field("launch_token")
        return f"aos.cloud-vm/v1 {self.field('identity')}" + (f" {token}" if token else "")

    def banner_notice(self, deadline: str) -> str:
        if not self.o.spot and self.shutdown_seconds <= 0:
            return ""
        parts = ["Ephemeral AOS VM. "]
        if self.shutdown_seconds > 0:
            parts.append(f"Automatic deletion scheduled: {deadline}. ")
            parts.append(
                "GCP may begin deletion up to 30 seconds later. "
                if self.o.provider == "gcp"
                else "AWS Scheduler uses minute precision; retries can delay deletion. "
            )
        else:
            parts.append("No automatic deletion is scheduled. ")
        if self.o.spot:
            parts.append("Spot capacity may end earlier. ")
        return "".join(parts)

    def load_state(self) -> None:
        if not self.state_path.is_file():
            fail("no resource record exists")
        if (
            self.field("schema") != "aos.cloud-vm/v1"
            or self.field("provider") != self.o.provider
            or self.field("name") != self.o.name
        ):
            fail("resource record belongs to another deployment")
        for attr in ("project", "account", "region", "zone", "network", "subnet", "bucket"):
            setattr(self.o, attr, self.field(attr))

    def verify_account(self) -> None:
        if self.o.provider == "gcp":
            need("gcloud")
            actual = self.gcp("projects", "describe", self.o.project, "--format=value(projectId)", capture=True).stdout.strip()
            if actual != self.o.project:
                fail("GCP project identity mismatch")
        else:
            need("aws")
            actual = self.aws("sts", "get-caller-identity", "--query", "Account", "--output", "text", capture=True).stdout.strip()
            if actual != self.o.account:
                fail("AWS account identity mismatch")

    def verify_aws_instance(self, data: dict[str, object]) -> bool:
        instances = self.aws_instances(data)
        if len(instances) != 1:
            return False
        inst = instances[0]
        owner, token = self.field("identity"), self.field("launch_token")
        has_owner = any(tag.get("Key") == "aos-cloud-vm" and tag.get("Value") == owner for tag in (inst.get("Tags") or []))
        return has_owner and (token == "" or inst.get("ClientToken") == token)

    def delete_schedule(self) -> None:
        schedule = self.field("schedule")
        if not schedule:
            return
        res = self.aws("scheduler", "get-schedule", "--name", schedule, "--group-name", "default", capture=True, check=False)
        if res.returncode == 0:
            if json.loads(res.stdout).get("Description") != self.field("schedule_owner"):
                fail("scheduled deletion belongs to another launch")
            self.aws("scheduler", "delete-schedule", "--name", schedule, "--group-name", "default")
        elif "ResourceNotFoundException" not in res.stderr:
            fail("cannot verify recorded deletion schedule")
        self.record("schedule", "")

    def remove_recorded_objects(self, keys: tuple[str, ...]) -> None:
        for key in keys:
            obj = self.field(key)
            if not obj:
                continue
            if self.o.provider == "gcp":
                self.gcp("storage", "rm", f"gs://{self.o.bucket}/{obj}")
            else:
                self.aws("s3", "rm", f"s3://{self.o.bucket}/{obj}")
            self.record(key, "")

    def remove_launch_files(self) -> None:
        for name in ("launch-config", "launch-config.sig", "user-data"):
            (self.state_dir / name).unlink(missing_ok=True)

    def delete_resources(self) -> None:
        self.load_state()
        self.verify_account()
        obj_keys = ("image_object", "config_object", "signature_object") if self.o.delete_image else ("config_object", "signature_object")
        if self.o.provider == "gcp":
            if self.field("instance") or self.field("launch_token"):
                owned = self.field("instance") or f"{self.o.name}-{self.field('identity')[:12]}"
                live = self.gcp_json("compute", "instances", "list", "--zones", self.o.zone, "--filter", f"name={owned}", "--format=json")
                if len(live) > 1:
                    fail("ambiguous VM cleanup lookup")
                if live:
                    if live[0].get("description") != self.vm_owner():
                        fail("recorded VM name now belongs to another owner")
                    if self.field("instance_id") and str(live[0].get("id", "")) != self.field("instance_id"):
                        fail("recorded VM was replaced")
                    self.gcp("compute", "instances", "delete", owned, "--zone", self.o.zone)
                elif self.field("launch_phase") == "launching":
                    fail("launch outcome is unresolved; retain the state and retry after the provider operation settles")
                self.record("instance", "")
            if self.field("firewall"):
                self.gcp("compute", "firewall-rules", "delete", self.field("firewall"))
                self.record("firewall", "")
            if self.o.delete_image and self.field("owns_image") == "true" and self.field("image"):
                self.gcp("compute", "images", "delete", self.field("image"))
                self.record("image", "")
            self.remove_recorded_objects(obj_keys)
        else:
            if not self.field("instance") and self.field("launch_token"):
                live = self.aws_json("ec2", "describe-instances", "--filters", f"Name=client-token,Values={self.field('launch_token')}")
                instances = self.aws_instances(live)
                if instances:
                    if not self.verify_aws_instance(live):
                        fail("AWS launch-token cleanup found unexpected ownership")
                    self.record("instance", instances[0]["InstanceId"])
                elif self.field("launch_phase") == "launching":
                    fail("AWS launch outcome is unresolved; retain the token and retry cleanup after it becomes visible")
            if self.field("instance"):
                inst_id = self.field("instance")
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
                    if self.field("launch_phase") not in ("active", "terminated") and self.field("launch_token"):
                        fail("AWS instance creation is not yet resolved; keep the launch evidence")
                self.record("instance", "")
            self.delete_schedule()
            if self.field("owns_security_group") == "true" and self.field("security_group"):
                self.aws("ec2", "delete-security-group", "--group-id", self.field("security_group"))
                self.record("security_group", "")
            if self.o.delete_image and self.field("owns_image") == "true" and self.field("image"):
                self.aws("ec2", "deregister-image", "--image-id", self.field("image"))
                self.record("image", "")
            if self.o.delete_image and self.field("import_task") and not self.field("snapshot"):
                self.aws("ec2", "cancel-import-task", "--import-task-id", self.field("import_task"), capture=True)
                self.record("import_task", "")
            if self.o.delete_image and self.field("snapshot"):
                self.aws("ec2", "delete-snapshot", "--snapshot-id", self.field("snapshot"))
                self.record("snapshot", "")
            self.remove_recorded_objects(obj_keys)

        self.clear_fields(EPHEMERAL_KEYS)
        self.remove_launch_files()
        print(f"Deleted resources recorded in {self.state_path}")

    def validate_launch_inputs(self) -> None:
        o = self.o
        for attr in ("region", "zone", "network", "subnet", "bucket", "hub", "registry", "release", "package", "machine_type", "ssh_key"):
            if not getattr(o, attr):
                fail(f"--{attr.replace('_', '-')} is required")
        if not o.hub.startswith("https://"):
            fail("--hub requires HTTPS")
        if o.architecture not in ("x86_64", "aarch64"):
            fail("unsupported architecture")
        if not re.fullmatch(r"[0-9]+", o.disk_size) or not 8 <= int(o.disk_size) <= 16384:
            fail("--disk-size must be 8..16384 GiB")
        if not re.fullmatch(r"[0-9]+", o.config_url_ttl) or not 300 <= int(o.config_url_ttl) <= 604800:
            fail("--config-url-ttl must be 300..604800 seconds")
        if o.spot_raw not in ("true", "false"):
            fail("--spot must be true or false")
        self.shutdown_seconds = parse_shutdown_after(o.shutdown_after)

        if o.provider == "gcp":
            if not o.project or o.account:
                fail("GCP requires --project and does not accept --account")
            if o.architecture != "x86_64":
                fail("GCP launcher currently supports qualified x86_64 VirtIO machine families only")
            if not o.machine_type.startswith(("e2-", "n2-", "n2d-")):
                fail("GCP requires a VirtIO-capable e2, n2, or n2d machine type")
            if not o.zone.startswith(f"{o.region}-"):
                fail("zone does not belong to the explicit region")
            if o.scheduler_role:
                fail("--scheduler-role is only supported for AWS")
        else:
            if not re.fullmatch(r"[0-9]{12}", o.account) or not o.import_role:
                fail("AWS requires --account with 12 digits and --import-role")
            if self.shutdown_seconds > 0 and not re.fullmatch(rf"arn:aws:iam::{re.escape(o.account)}:role/[A-Za-z0-9+=,.@_/-]+", o.scheduler_role):
                fail("finite AWS lifetime requires --scheduler-role in the explicit account (or --shutdown-after never)")

        if o.private_access:
            if o.ssh_cidr:
                fail("choose --ssh-cidr or --private-access")
            if o.provider == "aws" and not o.existing_security_group:
                fail("AWS private access requires --security-group allowing your existing private route")
        elif not o.ssh_cidr:
            fail("explicit --ssh-cidr or --private-access is required")

    def build_config_template(self) -> None:
        o = self.o
        if o.ssh_cidr:
            net = ipaddress.ip_network(o.ssh_cidr, strict=True)
            if net.version != 4 or net.prefixlen < 8:
                fail("SSH ingress requires an explicit IPv4 CIDR narrower than /7")
        key = Path(o.ssh_key).read_text(encoding="utf-8").strip()
        if "\n" in key or not re.fullmatch(r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [A-Za-z0-9+/]+={0,2}(?: [^\r\n]*)?", key):
            fail("SSH key must contain one OpenSSH public key, without options")

        configs: list[Path] = []
        assignments: dict[tuple[str, ...], object] = {}
        for flag, raw in o.config_args:
            if flag == "--config":
                configs.append(Path(raw).resolve(strict=True))
                continue
            path_str, sep, val_str = raw.partition("=")
            if not sep:
                raise ValueError(flag + " requires PATH=VALUE")
            path = parse_option_path(path_str)
            value: object = val_str
            if flag == "--set-file":
                value = Path(val_str).read_text(encoding="utf-8")
            elif flag == "--set":
                try:
                    value = json.loads(val_str, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
                except (ValueError, json.JSONDecodeError):
                    pass
            assignments[path] = value
        for path in assignments:
            if any(path[:length] in assignments for length in range(1, len(path))):
                raise ValueError("assignment parent/child collision: " + repr(path))

        root = Path(o.config_root).resolve(strict=True) if o.config_root else None
        files: dict[str, str] = {}
        if root is not None:
            total = 0
            for index, entry in enumerate(root.rglob("*")):
                if index >= 32000:
                    raise ValueError("config root exceeds 32000 directory entries")
                rel = entry.relative_to(root).as_posix()
                parts = rel.split("/")
                if entry.is_symlink() or len(parts) > 32 or len(rel) > 512 or any(not re.fullmatch(r"[A-Za-z0-9_.-]+", p) or p in (".", "..") for p in parts):
                    raise ValueError("unsafe config source path: " + rel)
                if entry.is_dir():
                    continue
                if not entry.is_file():
                    raise ValueError("config source contains a special file")
                if rel == "_aos_cloud" or rel.startswith("_aos_cloud/"):
                    raise ValueError("_aos_cloud is reserved for generated configuration")
                total += entry.stat().st_size
                if total > 8 * 1024 * 1024 or len(files) >= 1000:
                    raise ValueError("config root exceeds 8 MiB or 1000 files")
                files[rel] = base64.b64encode(entry.read_bytes()).decode()

        def module_expression(path: Path) -> str:
            if path.suffix not in (".nix", ".json", ".toml"):
                raise ValueError("config must be .nix, .json, or .toml")
            if root is not None:
                rel = path.relative_to(root).as_posix()
                if rel not in files:
                    raise ValueError("config entrypoint is not a regular included file")
                source = "../" + rel
                if path.suffix == ".nix":
                    return f"(import ./{source})"
                data = f"(builtins.readFile ./{source})"
            else:
                text = path.read_text(encoding="utf-8")
                if path.suffix == ".nix":
                    return f"({text}\n)"
                data = nix_string(text)
            return f"(builtins.from{'JSON' if path.suffix == '.json' else 'TOML'} {data})"

        expressions = [module_expression(path) for path in configs]
        values = [
            f"(lib.setAttrByPath [ {' '.join(nix_string(p) for p in path)} ] "
            f"(lib.mkOverride 60 (builtins.fromJSON {nix_string(json.dumps(val, ensure_ascii=False, allow_nan=False, separators=(',', ':')))})))"
            for path, val in assignments.items()
        ]
        subs = {
            "FIRST": expressions[0] if expressions else "{}",
            "ADDITIONAL": " ".join(expressions[1:]),
            "ASSIGNMENTS": "\n    ".join(values),
            "KEY": nix_string(key + "\n"),
        }
        prefix, suffix = MODULE_TEMPLATE.split("BANNER")
        subst = lambda part: re.sub(r"\b(FIRST|ADDITIONAL|ASSIGNMENTS|KEY)\b", lambda m: subs[m.group()], part)
        self.config_mode = "bundle" if root is not None else "literal"
        (self.state_dir / "config-template.json").write_text(
            json.dumps(dict(prefix=subst(prefix), suffix=subst(suffix), files=files, mode=self.config_mode)),
            encoding="utf-8",
        )
        (self.state_dir / "config-mode").write_text(self.config_mode, encoding="utf-8")

    def render_config(self, target: Path, notice: str) -> None:
        template = json.loads((self.state_dir / "config-template.json").read_text(encoding="utf-8"))
        fragment = f"case $- in *i*) printf '%s\\n' {shlex.quote(notice)};; esac\n" if notice else ""
        module = template["prefix"] + nix_string(fragment) + template["suffix"]
        if template["mode"] == "bundle":
            files = dict(template["files"])
            files["_aos_cloud/entry.nix"] = base64.b64encode(module.encode()).decode()
            if sum(len(base64.b64decode(v)) for v in files.values()) > 8 * 1024 * 1024:
                fail("config root plus generated entrypoint exceeds 8 MiB")
            payload = json.dumps(dict(schema="aos.config-bundle/v1", entrypoint="_aos_cloud/entry.nix", files=files), sort_keys=True, separators=(",", ":")).encode()
        else:
            payload = module.encode()
        if len(payload) > 16 * 1024 * 1024:
            fail("encoded configuration exceeds 16 MiB")
        target.write_bytes(payload)

    def prepare_plan(self) -> dict[str, object]:
        o = self.o
        self.build_config_template()
        config_payload = self.state_dir / "config-payload"
        self.render_config(config_payload, self.banner_notice("assigned when VM launch begins (UTC)"))

        need(o.aos)
        self.selection = [
            "--hub", o.hub, "--registry", o.registry, "--release", o.release,
            "--package", o.package, "--architecture", o.architecture, "--format", "raw",
        ]
        sel_text = self.run_cmd([o.aos, "--json", "image", "show", *self.selection], capture=True).stdout
        (self.state_dir / "image-selection.json").write_text(sel_text, encoding="utf-8")
        sel = json.loads(sel_text)
        image_sha = sel.get("sha256", "")
        if not isinstance(image_sha, str) or not re.fullmatch(r"[a-f0-9]{64}", image_sha):
            fail("image selection lacks a valid sha256")
        if sel.get("release") != o.release:
            fail("resolved release differs from immutable selection")
        self.config_sha = sha256_file(config_payload)

        info_path = self.state_dir / "image-info.json"
        self.run_cmd([o.aos, "image", "download", *self.selection, "--metadata-only", "--output", str(info_path)], capture=True)
        info = json.loads(info_path.read_text(encoding="utf-8"))
        caps = info.get("capabilities", {})
        protocols = caps.get("configuration", info.get("configurationCapabilities", []))
        if self.config_mode == "bundle" and "aos.config-bundle/v1" not in protocols:
            fail("selected image lacks aos.config-bundle/v1; use self-contained --config/--set or publish a bundle-capable image")
        logical_size = info.get("disk", {}).get("logical", {}).get("size_bytes", info.get("virtualSizeBytes", 0))
        if not logical_size or logical_size > int(o.disk_size) * 1024**3:
            fail("boot volume is smaller than the authenticated logical disk, or geometry is missing")
        if not caps:
            fail("selected image lacks an authenticated driver inventory required for cloud preflight")
        if caps.get("kernel_options", {}).get("CONFIG_EFI") != "y":
            fail("image does not advertise EFI support")
        for driver in (["virtio_pci", "virtio_scsi", "virtio_net"] if o.provider == "gcp" else ["nvme", "ena"]):
            for stage in ("initrd", "runtime"):
                if driver not in caps.get("builtin_drivers", []) and driver not in caps.get("stages", {}).get(stage, {}).get("modules", {}):
                    fail(f"image lacks {driver} in {stage}")

        self.pointer = self.config_mode == "bundle" or bool(o.config_signing_key) or config_payload.stat().st_size > 15000
        if self.pointer and o.provider == "gcp":
            if "aos.config-bundle/v1" not in protocols:
                fail("GCP pointer delivery requires a bundle-capable guest; use smaller unsigned inline input on this image")
            if not o.signer:
                fail("GCP pointer delivery requires --url-signer (an existing signing service account)")

        intent = {
            "preparation": "aos.cloud-vm/v1", "provider": o.provider, "name": o.name,
            "project": o.project, "account": o.account, "region": o.region, "zone": o.zone,
            "network": o.network, "subnet": o.subnet, "bucket": o.bucket, "machine": o.machine_type,
            "disk": o.disk_size, "source": image_sha, "config": self.config_sha, "cidr": o.ssh_cidr,
            "private": "true" if o.private_access else "false", "architecture": o.architecture,
            "securityGroup": o.existing_security_group, "spot": o.spot,
            "shutdownAfterSeconds": self.shutdown_seconds, "schedulerRole": o.scheduler_role,
        }
        intent_bytes = (json.dumps(intent, indent=2) + "\n").encode("utf-8")
        (self.state_dir / "intent.json").write_bytes(intent_bytes)
        self.identity = sha256_bytes(intent_bytes)

        if self.state_path.exists():
            if self.field("identity") != self.identity:
                fail("state directory has different source/preparation identity; choose another directory")
        else:
            write_json_atomic(self.state_path, dict(intent, schema="aos.cloud-vm/v1", identity=self.identity))

        if o.image_state_dir:
            source_state = Path(o.image_state_dir) / "resources.json"
            if not source_state.is_file():
                fail("image-state directory has no resource record")
            src_doc = json.loads(source_state.read_text(encoding="utf-8"))
            for key in ("provider", "project", "account", "region", "source", "disk", "architecture"):
                if str(src_doc.get(key) or "") != self.field(key):
                    fail(f"reused image has different {key} identity")
            image = src_doc.get("image") or ""
            if not image:
                fail("image-state directory has no recorded image")
            if self.field("image") and self.field("image") != image:
                fail("state already records a different image")
            self.record("image", image)
            self.record("image_owner_identity", src_doc.get("image_owner_identity") or src_doc["identity"])
            self.record("owns_image", "false")

        self.resource_name = f"{o.name}-{self.identity[:12]}"
        self.object_prefix = f"aos-cloud-vm/{self.resource_name}"
        return intent

    def prepare_disk(self) -> None:
        need("zstd")
        dl_path, raw_path = self.state_dir / "image.download", self.state_dir / "disk.raw"
        self.run_cmd([self.o.aos, "image", "download", *self.selection, "--output", str(dl_path)])
        compression = json.loads((self.state_dir / "image-selection.json").read_text(encoding="utf-8")).get("compression", "")
        if compression == "zstd":
            self.run_cmd(["zstd", "-d", "-f", str(dl_path), "-o", str(raw_path)])
        elif compression == "none":
            self.run_cmd(["cp", "--sparse=always", str(dl_path), str(raw_path)])
        else:
            fail("unsupported authenticated raw compression")
        info = json.loads((self.state_dir / "image-info.json").read_text(encoding="utf-8"))
        expected = info.get("disk", {}).get("logical", {}).get("sha256") or info.get("logicalDiskSha256")
        if not expected or sha256_file(raw_path) != str(expected).removeprefix("sha256:"):
            fail("decompressed logical disk hash mismatch")
        need("sgdisk")
        self.run_cmd(["truncate", "-s", f"{self.o.disk_size}G", str(raw_path)])
        self.run_cmd(["sgdisk", "-e", str(raw_path)], capture=True)
        self.record("prepared_sha256", sha256_file(raw_path))

    def verify_image(self) -> None:
        owner = self.field("image_owner_identity")
        if not owner:
            fail("image record has no ownership identity")
        expected_desc = f"aos.cloud-vm/v1 {owner}"
        if self.o.provider == "gcp":
            for _ in range(360):
                doc = self.gcp_json("compute", "images", "describe", self.field("image"), "--format=json")
                if doc.get("description") != expected_desc:
                    fail("cloud image ownership/source identity mismatch")
                status = doc.get("status")
                if status == "READY":
                    return
                if status == "PENDING":
                    self.run_cmd(["sleep", "10"])
                else:
                    fail(f"cloud image is not usable (status: {status})")
            fail("cloud image remained PENDING for one hour; retry after checking the provider operation")
        actual = self.aws("ec2", "describe-images", "--owners", self.o.account, "--image-ids", self.field("image"), "--query", "Images[0].Description", "--output", "text", capture=True).stdout.strip()
        if actual != expected_desc:
            fail("AMI ownership/source identity mismatch")

    def create_image(self) -> None:
        if self.field("image"):
            self.verify_image()
            print(f"Reusing owned image {self.field('image')}")
            return
        expected_desc = f"aos.cloud-vm/v1 {self.identity}"
        if self.o.provider == "gcp":
            matches = self.gcp_json("compute", "images", "list", "--no-standard-images", "--filter", f"name={self.resource_name}", "--format=json")
            if matches:
                if matches[0].get("description") != expected_desc:
                    fail("image name belongs to different preparation identity")
                self.record("image", self.resource_name)
                self.record("image_owner_identity", self.identity)
                self.record("owns_image", "true")
                self.verify_image()
                return
        else:
            images = self.aws_json("ec2", "describe-images", "--owners", self.o.account, "--filters", f"Name=name,Values={self.resource_name}").get("Images", [])
            if images:
                if images[0].get("Description") != expected_desc:
                    fail("AMI name belongs to different preparation identity")
                self.record("image", images[0]["ImageId"])
                self.record("image_owner_identity", self.identity)
                self.record("owns_image", "true")
                self.verify_image()
                return

        self.prepare_disk()
        self.record("owns_image", "true")
        self.record("image_owner_identity", self.identity)
        if self.o.provider == "gcp":
            need("tar")
            tar_path = self.state_dir / "disk.tar.gz"
            self.run_cmd(["tar", "--format=oldgnu", "--sparse", "-C", str(self.state_dir), "-czf", str(tar_path), "disk.raw"])
            obj = f"{self.object_prefix}/disk.tar.gz"
            probe = self.gcp("storage", "objects", "describe", f"gs://{self.o.bucket}/{obj}", "--format=json", capture=True, check=False)
            if probe.returncode == 0:
                meta = json.loads(probe.stdout)
                actual_sha = (meta.get("metadata") or {}).get("aos-prepared-sha256") or (meta.get("custom_metadata") or {}).get("aos-prepared-sha256") or ""
                if actual_sha != self.field("prepared_sha256"):
                    fail("existing image upload has different preparation identity")
            else:
                self.gcp("storage", "cp", "--if-generation-match=0", "--custom-metadata", f"aos-prepared-sha256={self.field('prepared_sha256')}", str(tar_path), f"gs://{self.o.bucket}/{obj}")
            self.record("image_object", obj)
            self.gcp(
                "compute", "images", "create", self.resource_name, "--source-uri", f"gs://{self.o.bucket}/{obj}",
                "--guest-os-features", "UEFI_COMPATIBLE", "--architecture", "X86_64",
                "--labels", f"aos-cloud-vm={self.identity[:63]}", "--description", expected_desc,
            )
            self.record("image", self.resource_name)
        else:
            obj = f"{self.object_prefix}/disk.raw"
            self.aws("s3", "cp", str(self.state_dir / "disk.raw"), f"s3://{self.o.bucket}/{obj}", "--only-show-errors")
            self.record("image_object", obj)
            import_disk = self.state_dir / "import-disk.json"
            import_disk.write_text(json.dumps({"Format": "RAW", "UserBucket": {"S3Bucket": self.o.bucket, "S3Key": obj}}), encoding="utf-8")
            if not self.field("import_task"):
                task = self.aws(
                    "ec2", "import-snapshot", "--description", expected_desc, "--client-token", self.identity[:64],
                    "--role-name", self.o.import_role, "--disk-container", f"file://{import_disk}",
                    "--query", "ImportTaskId", "--output", "text", capture=True,
                ).stdout.strip()
                self.record("import_task", task)
            for _ in range(360):
                doc = self.aws_json("ec2", "describe-import-snapshot-tasks", "--import-task-ids", self.field("import_task"))
                (self.state_dir / "import-status.json").write_text(json.dumps(doc), encoding="utf-8")
                detail = doc["ImportSnapshotTasks"][0]["SnapshotTaskDetail"]
                status = detail.get("Status")
                if status == "completed":
                    self.record("snapshot", detail["SnapshotId"])
                    break
                if status in ("active", "pending"):
                    self.run_cmd(["sleep", "10"])
                else:
                    fail(f"snapshot import failed ({status}); inspect {self.state_dir / 'import-status.json'}")
            if not self.field("snapshot"):
                fail("snapshot import timed out; rerun image-create to resume")
            mappings = self.state_dir / "image-mappings.json"
            mappings.write_text(json.dumps([{"DeviceName": "/dev/sda1", "Ebs": {"SnapshotId": self.field("snapshot"), "VolumeType": "gp3", "DeleteOnTermination": True}}]), encoding="utf-8")
            image = self.aws(
                "ec2", "register-image", "--name", self.resource_name, "--description", expected_desc,
                "--architecture", "arm64" if self.o.architecture == "aarch64" else self.o.architecture,
                "--virtualization-type", "hvm", "--boot-mode", "uefi", "--ena-support",
                "--root-device-name", "/dev/sda1", "--block-device-mappings", f"file://{mappings}",
                "--query", "ImageId", "--output", "text", capture=True,
            ).stdout.strip()
            self.record("image", image)
            self.aws("ec2", "wait", "image-available", "--image-ids", image)

    def preflight_scheduler(self) -> None:
        if self.o.provider != "aws" or self.shutdown_seconds <= 0:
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

    def freeze_launch(self) -> None:
        if not self.field("launch_token"):
            state = self.read_state()
            now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
            deadline = now + datetime.timedelta(seconds=self.shutdown_seconds)
            state.update(
                launch_token=str(uuid.uuid4()), launch_phase="prepared",
                user_data_sha256="", config_url_expires_epoch="", payload_sha256="",
                deadline=deadline.strftime("%Y-%m-%dT%H:%M:%SZ") if self.shutdown_seconds else "",
                deadline_epoch=int(deadline.timestamp()) if self.shutdown_seconds else "",
            )
            write_json_atomic(self.state_path, state)
        launch_cfg = self.state_dir / "launch-config"
        if not self.field("payload_sha256"):
            self.render_config(launch_cfg, self.banner_notice(self.field("deadline")))
            self.record("payload_sha256", sha256_file(launch_cfg))
        if not launch_cfg.is_file() or sha256_file(launch_cfg) != self.field("payload_sha256"):
            fail("frozen launch configuration is missing or modified")
        if self.shutdown_seconds > 0 and int(self.field("deadline_epoch")) <= int(time.time()) + 30:
            fail("launch deadline has elapsed or is too near; this attempt cannot be extended")
        self.config_sha = self.field("payload_sha256")

    def retire_launch(self) -> None:
        if self.o.provider == "aws":
            self.delete_schedule()
        self.remove_recorded_objects(("config_object", "signature_object"))
        self.clear_fields(("instance", *EPHEMERAL_KEYS))
        self.remove_launch_files()

    def verify_schedule_doc(self, doc: dict[str, object]) -> bool:
        target = doc.get("Target") or {}
        try:
            target_input = json.loads(target.get("Input", ""))
        except (TypeError, ValueError):
            return False
        return (
            doc.get("Description") == self.vm_owner()
            and doc.get("State") == "ENABLED"
            and doc.get("ScheduleExpression") == f"at({self.field('deadline').removesuffix('Z')})"
            and doc.get("ScheduleExpressionTimezone") == "UTC"
            and (doc.get("FlexibleTimeWindow") or {}).get("Mode") == "OFF"
            and doc.get("ActionAfterCompletion") == "DELETE"
            and target.get("RoleArn") == self.o.scheduler_role
            and target.get("Arn") == SCHEDULER_TERMINATE_ARN
            and target_input == {"InstanceIds": [self.field("instance")]}
        )

    def ensure_schedule(self) -> bool:
        if self.shutdown_seconds <= 0:
            return True
        schedule = f"aos-{self.identity[:20]}-{self.field('launch_token')}"
        self.record("schedule", schedule)
        self.record("schedule_owner", self.vm_owner())
        res = self.aws("scheduler", "get-schedule", "--name", schedule, "--group-name", "default", capture=True, check=False)
        if res.returncode == 0:
            return self.verify_schedule_doc(json.loads(res.stdout))
        if "ResourceNotFoundException" not in res.stderr or int(self.field("deadline_epoch")) <= int(time.time()):
            return False
        target_path = self.state_dir / "schedule-target.json"
        target_path.write_text(json.dumps({
            "Arn": SCHEDULER_TERMINATE_ARN, "RoleArn": self.o.scheduler_role,
            "Input": json.dumps({"InstanceIds": [self.field("instance")]}),
            "RetryPolicy": {"MaximumEventAgeInSeconds": 3600, "MaximumRetryAttempts": 10},
        }), encoding="utf-8")
        self.aws(
            "scheduler", "create-schedule", "--name", schedule, "--group-name", "default",
            "--description", self.vm_owner(), "--client-token", self.field("launch_token"),
            "--schedule-expression", f"at({self.field('deadline').removesuffix('Z')})",
            "--schedule-expression-timezone", "UTC", "--flexible-time-window", '{"Mode":"OFF"}',
            "--action-after-completion", "DELETE", "--target", f"file://{target_path}",
            capture=True, check=False,
        )
        verify = self.aws("scheduler", "get-schedule", "--name", schedule, "--group-name", "default", capture=True, check=False)
        return verify.returncode == 0 and self.verify_schedule_doc(json.loads(verify.stdout))

    def finish_aws_launch(self) -> None:
        if self.ensure_schedule():
            self.record("launch_phase", "active")
            return
        if self.field("launch_phase") != "active":
            inst_id = self.field("instance")
            desc = self.aws("ec2", "describe-instances", "--instance-ids", inst_id, capture=True, check=False)
            if (
                desc.returncode == 0
                and self.verify_aws_instance(json.loads(desc.stdout))
                and self.aws("ec2", "terminate-instances", "--instance-ids", inst_id, capture=True, check=False).returncode == 0
                and self.aws("ec2", "wait", "instance-terminated", "--instance-ids", inst_id, capture=True, check=False).returncode == 0
            ):
                self.record("launch_phase", "terminated")
                fail("could not establish scheduled deletion; the new instance was terminated")
            fail("scheduled deletion and instance cleanup failed; keep the resource record and reconcile this instance immediately")
        fail("cannot verify the existing VM deletion schedule; its deadline was not changed")

    def publish_config(self) -> None:
        user_data, launch_cfg = self.state_dir / "user-data", self.state_dir / "launch-config"
        if self.field("user_data_sha256"):
            if not user_data.is_file() or sha256_file(user_data) != self.field("user_data_sha256"):
                fail("frozen launch metadata is missing or modified")
            if self.pointer and int(self.field("config_url_expires_epoch")) <= int(time.time()) + 30:
                fail("signed launch metadata has expired; this attempt cannot be retried with different user-data")
            return
        if not self.pointer:
            shutil.copyfile(launch_cfg, user_data)
            self.record("user_data_sha256", sha256_file(user_data))
            return
        o = self.o
        obj = f"{self.object_prefix}/config-{self.config_sha}"
        sig_path = self.state_dir / "launch-config.sig"
        if o.config_signing_key:
            need("ssh-keygen")
            sig_path.unlink(missing_ok=True)
            self.run_cmd(["ssh-keygen", "-Y", "sign", "-f", o.config_signing_key, "-n", "aos-config", str(launch_cfg)])
        sig_url = ""
        if o.provider == "gcp":
            self.gcp("storage", "cp", str(launch_cfg), f"gs://{o.bucket}/{obj}", capture=True)
            self.record("config_object", obj)
            url = self.gcp_json("storage", "sign-url", f"gs://{o.bucket}/{obj}", "--duration", f"{o.config_url_ttl}s", "--impersonate-service-account", o.signer, "--format=json")[0]["signed_url"]
            if o.config_signing_key:
                self.gcp("storage", "cp", str(sig_path), f"gs://{o.bucket}/{obj}.sig", capture=True)
                self.record("signature_object", f"{obj}.sig")
                sig_url = self.gcp_json("storage", "sign-url", f"gs://{o.bucket}/{obj}.sig", "--duration", f"{o.config_url_ttl}s", "--impersonate-service-account", o.signer, "--format=json")[0]["signed_url"]
        else:
            self.aws("s3", "cp", str(launch_cfg), f"s3://{o.bucket}/{obj}", "--only-show-errors")
            self.record("config_object", obj)
            url = self.aws("s3", "presign", f"s3://{o.bucket}/{obj}", "--expires-in", o.config_url_ttl, capture=True).stdout.strip()
            if o.config_signing_key:
                self.aws("s3", "cp", str(sig_path), f"s3://{o.bucket}/{obj}.sig", "--only-show-errors")
                self.record("signature_object", f"{obj}.sig")
                sig_url = self.aws("s3", "presign", f"s3://{o.bucket}/{obj}.sig", "--expires-in", o.config_url_ttl, capture=True).stdout.strip()

        doc: dict[str, str] = (
            {"schema": "aos.config-bundle-pointer/v1", "url": url, "sha256": self.config_sha, "entrypoint": "_aos_cloud/entry.nix"}
            if self.config_mode == "bundle"
            else {"host_nix_url": url, "sha256": self.config_sha}
        )
        if sig_url:
            doc["sig_url"] = sig_url
        user_data.write_text(json.dumps(doc), encoding="utf-8")
        self.record("config_url_expires_epoch", str(int(time.time()) + int(o.config_url_ttl)))
        self.record("user_data_sha256", sha256_file(user_data))

    def create_vm(self) -> None:
        o = self.o
        if not self.field("image"):
            fail("run image-create first")
        if o.provider == "gcp":
            live = self.gcp_json("compute", "instances", "list", "--zones", o.zone, "--filter", f"name={self.resource_name}", "--format=json")
            if len(live) > 1:
                fail("ambiguous VM ownership lookup")
            if live:
                inst = live[0]
                if not self.field("launch_token") or inst.get("description") != self.vm_owner():
                    fail("VM name belongs to a different launch attempt")
                if self.field("instance_id") and str(inst.get("id", "")) != self.field("instance_id"):
                    fail("recorded VM instance ID changed")
                sched = inst.get("scheduling") or {}
                if sched.get("provisioningModel", "STANDARD") != ("SPOT" if o.spot else "STANDARD"):
                    fail("VM capacity differs from recorded intent")
                remote_deadline = sched.get("terminationTime") or ""
                if self.shutdown_seconds > 0:
                    if not remote_deadline or parse_iso_epoch(remote_deadline) != int(self.field("deadline_epoch")) or sched.get("instanceTerminationAction") != "DELETE":
                        fail("VM deletion deadline differs from recorded intent")
                elif remote_deadline:
                    fail("VM has an unexpected deletion deadline")
                self.record("instance", self.resource_name)
                self.record("instance_id", str(inst["id"]))
                self.record("launch_phase", "active")
                print(f"Owned VM already exists: {self.field('instance')}")
                return
        elif self.field("launch_token"):
            live = self.aws_json("ec2", "describe-instances", "--filters", f"Name=client-token,Values={self.field('launch_token')}")
            instances = self.aws_instances(live)
            if len(instances) > 1:
                fail("ambiguous AWS launch-token lookup")
            if not instances and self.field("instance"):
                res = self.aws("ec2", "describe-instances", "--instance-ids", self.field("instance"), capture=True, check=False)
                if res.returncode != 0:
                    fail("recorded AWS instance is not yet visible; retry without changing this attempt")
                live = json.loads(res.stdout)
                instances = self.aws_instances(live)
                if len(instances) != 1:
                    fail("recorded AWS instance lookup is unresolved")
            if len(instances) == 1:
                if not self.verify_aws_instance(live):
                    fail("AWS launch token has unexpected ownership")
                inst = instances[0]
                self.record("instance", inst["InstanceId"])
                state_name = inst["State"]["Name"]
                if state_name == "shutting-down":
                    fail("previous VM is still terminating; retry after it is gone")
                if state_name != "terminated":
                    self.finish_aws_launch()
                    print(f"Owned VM already exists: {self.field('instance')}")
                    return

        if self.field("instance") or self.field("launch_phase") in ("active", "terminated"):
            self.retire_launch()

        self.verify_image()
        self.preflight_scheduler()
        network_interface = ""
        interfaces_path, vm_mappings_path = self.state_dir / "interfaces.json", self.state_dir / "vm-mappings.json"
        if o.provider == "gcp":
            subnet_doc = self.gcp_json("compute", "networks", "subnets", "describe", o.subnet, "--region", o.region, "--format=json")
            if str(subnet_doc.get("network", "")).rsplit("/", 1)[-1] != o.network:
                fail("subnet belongs to a different network")
            if not o.private_access and not self.field("firewall"):
                self.gcp(
                    "compute", "firewall-rules", "create", f"{self.resource_name}-ssh",
                    "--network", o.network, "--direction", "INGRESS", "--action", "ALLOW",
                    "--rules", "tcp:22", "--source-ranges", o.ssh_cidr,
                    "--target-tags", self.resource_name, "--description", f"aos.cloud-vm/v1 {self.identity}",
                )
                self.record("firewall", f"{self.resource_name}-ssh")
            network_interface = f"network={o.network},subnet={o.subnet},nic-type=VIRTIO_NET" + (",no-address" if o.private_access else "")
        else:
            sub = self.aws_json("ec2", "describe-subnets", "--subnet-ids", o.subnet)["Subnets"][0]
            if sub.get("VpcId") != o.network or sub.get("AvailabilityZone") != o.zone:
                fail("subnet does not match network/zone")
            if o.existing_security_group:
                vpc_id = self.aws("ec2", "describe-security-groups", "--group-ids", o.existing_security_group, "--query", "SecurityGroups[0].VpcId", "--output", "text", capture=True).stdout.strip()
                if vpc_id != o.network:
                    fail("security group belongs to another network")
                self.record("security_group", o.existing_security_group)
                self.record("owns_security_group", "false")
            elif not self.field("security_group"):
                group = self.aws("ec2", "create-security-group", "--group-name", f"{self.resource_name}-ssh", "--description", f"aos.cloud-vm/v1 {self.identity}", "--vpc-id", o.network, "--query", "GroupId", "--output", "text", capture=True).stdout.strip()
                self.record("security_group", group)
                self.record("owns_security_group", "true")
                self.aws("ec2", "authorize-security-group-ingress", "--group-id", group, "--protocol", "tcp", "--port", "22", "--cidr", o.ssh_cidr)
            interfaces_path.write_text(json.dumps([{"DeviceIndex": 0, "SubnetId": o.subnet, "Groups": [self.field("security_group")], "AssociatePublicIpAddress": not o.private_access, "DeleteOnTermination": True}]), encoding="utf-8")
            vm_mappings_path.write_text(json.dumps([{"DeviceName": "/dev/sda1", "Ebs": {"VolumeSize": int(o.disk_size), "VolumeType": "gp3", "DeleteOnTermination": True}}]), encoding="utf-8")

        self.freeze_launch()
        self.publish_config()
        if self.shutdown_seconds > 0 and int(self.field("deadline_epoch")) <= int(time.time()) + 30:
            fail("deadline is too near after metadata preparation; launch was not attempted")

        self.record("launch_phase", "launching")
        if o.provider == "gcp":
            cap = ["--provisioning-model", "SPOT", "--instance-termination-action", "DELETE", "--maintenance-policy", "TERMINATE"] if o.spot else ["--provisioning-model", "STANDARD"]
            if self.shutdown_seconds > 0:
                cap += ["--termination-time", self.field("deadline")]
                if not o.spot:
                    cap += ["--instance-termination-action", "DELETE"]
            created = self.gcp_json(
                "compute", "instances", "create", self.resource_name, "--zone", o.zone, "--machine-type", o.machine_type,
                "--image", self.field("image"), "--image-project", o.project, "--boot-disk-size", f"{o.disk_size}GB",
                "--boot-disk-auto-delete", "--network-interface", network_interface, "--tags", self.resource_name, *cap,
                "--no-restart-on-failure", "--no-shielded-secure-boot", "--no-service-account", "--no-scopes",
                "--metadata-from-file", f"user-data={self.state_dir / 'user-data'}", "--metadata", "block-project-ssh-keys=TRUE",
                "--labels", f"aos-cloud-vm={self.identity[:63]}", "--description", self.vm_owner(), "--format=json",
            )
            self.record("instance", self.resource_name)
            self.record("instance_id", str(created[0]["id"]))
            self.record("launch_phase", "active")
        else:
            cap = ["--instance-market-options", "MarketType=spot,SpotOptions={SpotInstanceType=one-time,InstanceInterruptionBehavior=terminate}"] if o.spot else []
            instance = self.aws(
                "ec2", "run-instances", "--image-id", self.field("image"), "--instance-type", o.machine_type,
                "--count", "1", "--client-token", self.field("launch_token"), "--placement", f"AvailabilityZone={o.zone}",
                "--network-interfaces", f"file://{interfaces_path}", "--block-device-mappings", f"file://{vm_mappings_path}", *cap,
                "--metadata-options", "HttpTokens=required,HttpEndpoint=enabled,HttpPutResponseHopLimit=1",
                "--tag-specifications", f"ResourceType=instance,Tags=[{{Key=aos-cloud-vm,Value={self.identity}}}]",
                "--user-data", f"file://{self.state_dir / 'user-data'}", "--query", "Instances[0].InstanceId", "--output", "text",
                capture=True,
            ).stdout.strip()
            self.record("instance", instance)
            self.finish_aws_launch()

        print(f"Created {'Spot' if o.spot else 'on-demand'} VM {self.field('instance')}.")
        if self.shutdown_seconds > 0:
            print(f"Scheduled deletion: {self.field('deadline')} (provider timing is approximate).")
        if o.provider == "gcp":
            iface = self.gcp_json("compute", "instances", "describe", self.field("instance"), "--zone", o.zone, "--format=json")["networkInterfaces"][0]
            address = (iface.get("accessConfigs") or [{}])[0].get("natIP") or iface.get("networkIP")
        else:
            inst = self.aws_json("ec2", "describe-instances", "--instance-ids", self.field("instance"))["Reservations"][0]["Instances"][0]
            address = inst.get("PublicIpAddress") or inst.get("PrivateIpAddress")
        print(f"SSH (after boot completes): ssh -i <matching-private-key> root@{address}")


def main(argv: list[str]) -> None:
    os.umask(0o077)
    command, opts = parse_cli(argv)
    if opts.provider not in ("gcp", "aws"):
        fail("--provider must be gcp or aws")
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", opts.name):
        fail("--name must be 1..40 lowercase letters/digits/hyphens, starting with a letter")
    if not opts.state_dir:
        fail("--state-dir is required")

    state_dir = Path(opts.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    state_dir = state_dir.resolve()
    state_dir.chmod(0o700)
    lock_dir = state_dir / "lock"
    try:
        lock_dir.mkdir()
    except FileExistsError:
        fail(f"state directory is locked: {lock_dir}")

    try:
        launcher = Launcher(opts, state_dir)
        if command == "delete":
            launcher.delete_resources()
            return
        launcher.validate_launch_inputs()
        intent = launcher.prepare_plan()
        if command == "plan":
            print(json.dumps(dict(
                intent,
                configurationMode=launcher.config_mode,
                pointerDelivery="true" if launcher.pointer else "false",
                capacity="spot" if opts.spot else "on-demand",
                secureBoot=False,
            ), indent=2))
            return
        launcher.verify_account()
        if command in ("image-create", "up"):
            launcher.create_image()
        if command in ("vm-create", "up"):
            launcher.create_vm()
    finally:
        if lock_dir.is_dir():
            lock_dir.rmdir()


if __name__ == "__main__":
    main(sys.argv[1:])
