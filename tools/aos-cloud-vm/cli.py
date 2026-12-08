"""CLI argument parsing, validation, and subprocess helpers for aos-cloud-vm."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
import shutil
import subprocess
import sys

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


def fail(message: str) -> None:
    print(f"aos-cloud-vm: {message}", file=sys.stderr)
    raise SystemExit(1)


def need(command: str) -> None:
    if shutil.which(command) is None:
        fail(f"required command is unavailable: {command}")


def run_cmd(
    argv: list[str],
    *,
    capture: bool = False,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        argv,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )
    if check and res.returncode != 0:
        if capture and res.stderr:
            sys.stderr.write(res.stderr)
        raise SystemExit(res.returncode)
    return res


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


def validate_launch_inputs(opts: Options) -> int:
    """Validates launch options and returns the parsed shutdown duration in seconds."""
    for attr in (
        "region", "zone", "network", "subnet", "bucket", "hub",
        "registry", "release", "package", "machine_type", "ssh_key",
    ):
        if not getattr(opts, attr):
            fail(f"--{attr.replace('_', '-')} is required")
    if not opts.hub.startswith("https://"):
        fail("--hub requires HTTPS")
    if opts.architecture not in ("x86_64", "aarch64"):
        fail("unsupported architecture")
    if not re.fullmatch(r"[0-9]+", opts.disk_size) or not 8 <= int(opts.disk_size) <= 16384:
        fail("--disk-size must be 8..16384 GiB")
    if not re.fullmatch(r"[0-9]+", opts.config_url_ttl) or not 300 <= int(opts.config_url_ttl) <= 604800:
        fail("--config-url-ttl must be 300..604800 seconds")
    if opts.spot_raw not in ("true", "false"):
        fail("--spot must be true or false")
    shutdown_seconds = parse_shutdown_after(opts.shutdown_after)

    if opts.provider == "gcp":
        if not opts.project or opts.account:
            fail("GCP requires --project and does not accept --account")
        if opts.architecture != "x86_64":
            fail("GCP launcher currently supports qualified x86_64 VirtIO machine families only")
        if not opts.machine_type.startswith(("e2-", "n2-", "n2d-")):
            fail("GCP requires a VirtIO-capable e2, n2, or n2d machine type")
        if not opts.zone.startswith(f"{opts.region}-"):
            fail("zone does not belong to the explicit region")
        if opts.scheduler_role:
            fail("--scheduler-role is only supported for AWS")
    else:
        if not re.fullmatch(r"[0-9]{12}", opts.account) or not opts.import_role:
            fail("AWS requires --account with 12 digits and --import-role")
        if shutdown_seconds > 0 and not re.fullmatch(
            rf"arn:aws:iam::{re.escape(opts.account)}:role/[A-Za-z0-9+=,.@_/-]+",
            opts.scheduler_role,
        ):
            fail("finite AWS lifetime requires --scheduler-role in the explicit account (or --shutdown-after never)")

    if opts.private_access:
        if opts.ssh_cidr:
            fail("choose --ssh-cidr or --private-access")
        if opts.provider == "aws" and not opts.existing_security_group:
            fail("AWS private access requires --security-group allowing your existing private route")
    elif not opts.ssh_cidr:
        fail("explicit --ssh-cidr or --private-access is required")

    return shutdown_seconds
