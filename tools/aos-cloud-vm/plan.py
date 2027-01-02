"""Configuration bundling, preflight planning, disk prep, and launch metadata."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import datetime
import ipaddress
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import time
import uuid

from cli import Options, fail, need, run_cmd
from state import StateStore, sha256_bytes, sha256_file, write_json_atomic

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


def nix_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False).replace("${", "\\${")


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


def banner_notice(opts: Options, shutdown_seconds: int, deadline: str) -> str:
    if not opts.spot and shutdown_seconds <= 0:
        return ""
    parts = ["Ephemeral AOS VM. "]
    if shutdown_seconds > 0:
        parts.append(f"Automatic deletion scheduled: {deadline}. ")
        parts.append(
            "GCP may begin deletion up to 30 seconds later. "
            if opts.provider == "gcp"
            else "AWS Scheduler uses minute precision; retries can delay deletion. "
        )
    else:
        parts.append("No automatic deletion is scheduled. ")
    if opts.spot:
        parts.append("Spot capacity may end earlier. ")
    return "".join(parts)


@dataclass
class LaunchPlan:
    """Resolved deployment plan and identity derived from operator inputs."""

    intent: dict[str, object]
    identity: str
    resource_name: str
    object_prefix: str
    selection: list[str]
    config_mode: str
    config_sha: str
    pointer: bool
    shutdown_seconds: int


def build_config_template(opts: Options, state_dir: Path) -> str:
    if opts.ssh_cidr:
        net = ipaddress.ip_network(opts.ssh_cidr, strict=True)
        if net.version != 4 or net.prefixlen < 8:
            fail("SSH ingress requires an explicit IPv4 CIDR narrower than /7")
    key = Path(opts.ssh_key).read_text(encoding="utf-8").strip()
    if "\n" in key or not re.fullmatch(
        r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [A-Za-z0-9+/]+={0,2}(?: [^\r\n]*)?",
        key,
    ):
        fail("SSH key must contain one OpenSSH public key, without options")

    configs: list[Path] = []
    assignments: dict[tuple[str, ...], object] = {}
    for flag, raw in opts.config_args:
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
                value = json.loads(
                    val_str,
                    parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")),
                )
            except (ValueError, json.JSONDecodeError):
                pass
        assignments[path] = value
    for path in assignments:
        if any(path[:length] in assignments for length in range(1, len(path))):
            raise ValueError("assignment parent/child collision: " + repr(path))

    root = Path(opts.config_root).resolve(strict=True) if opts.config_root else None
    files: dict[str, str] = {}
    if root is not None:
        total = 0
        for index, entry in enumerate(root.rglob("*")):
            if index >= 32000:
                raise ValueError("config root exceeds 32000 directory entries")
            rel = entry.relative_to(root).as_posix()
            parts = rel.split("/")
            if (
                entry.is_symlink()
                or len(parts) > 32
                or len(rel) > 512
                or any(not re.fullmatch(r"[A-Za-z0-9_.-]+", p) or p in (".", "..") for p in parts)
            ):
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
    config_mode = "bundle" if root is not None else "literal"
    (state_dir / "config-template.json").write_text(
        json.dumps(dict(prefix=subst(prefix), suffix=subst(suffix), files=files, mode=config_mode)),
        encoding="utf-8",
    )
    (state_dir / "config-mode").write_text(config_mode, encoding="utf-8")
    return config_mode


def render_config(state_dir: Path, target: Path, notice: str) -> None:
    template = json.loads((state_dir / "config-template.json").read_text(encoding="utf-8"))
    fragment = f"case $- in *i*) printf '%s\\n' {shlex.quote(notice)};; esac\n" if notice else ""
    module = template["prefix"] + nix_string(fragment) + template["suffix"]
    if template["mode"] == "bundle":
        files = dict(template["files"])
        files["_aos_cloud/entry.nix"] = base64.b64encode(module.encode()).decode()
        if sum(len(base64.b64decode(v)) for v in files.values()) > 8 * 1024 * 1024:
            fail("config root plus generated entrypoint exceeds 8 MiB")
        payload = json.dumps(
            dict(schema="aos.config-bundle/v1", entrypoint="_aos_cloud/entry.nix", files=files),
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    else:
        payload = module.encode()
    if len(payload) > 16 * 1024 * 1024:
        fail("encoded configuration exceeds 16 MiB")
    target.write_bytes(payload)


def prepare_plan(opts: Options, store: StateStore, shutdown_seconds: int) -> LaunchPlan:
    config_mode = build_config_template(opts, store.state_dir)
    config_payload = store.state_dir / "config-payload"
    render_config(
        store.state_dir,
        config_payload,
        banner_notice(opts, shutdown_seconds, "assigned when VM launch begins (UTC)"),
    )

    need(opts.aos)
    selection = [
        "--hub", opts.hub, "--registry", opts.registry, "--release", opts.release,
        "--package", opts.package, "--architecture", opts.architecture, "--format", "raw",
    ]
    sel_text = run_cmd([opts.aos, "--json", "image", "show", *selection], capture=True).stdout
    (store.state_dir / "image-selection.json").write_text(sel_text, encoding="utf-8")
    sel = json.loads(sel_text)
    image_sha = sel.get("sha256", "")
    if not isinstance(image_sha, str) or not re.fullmatch(r"[a-f0-9]{64}", image_sha):
        fail("image selection lacks a valid sha256")
    if sel.get("release") != opts.release:
        fail("resolved release differs from immutable selection")
    config_sha = sha256_file(config_payload)

    info_path = store.state_dir / "image-info.json"
    run_cmd([opts.aos, "image", "download", *selection, "--metadata-only", "--output", str(info_path)], capture=True)
    info = json.loads(info_path.read_text(encoding="utf-8"))
    caps = info.get("capabilities", {})
    protocols = caps.get("configuration", info.get("configurationCapabilities", []))
    if config_mode == "bundle" and "aos.config-bundle/v1" not in protocols:
        fail("selected image lacks aos.config-bundle/v1; use self-contained --config/--set or publish a bundle-capable image")
    logical_size = info.get("disk", {}).get("logical", {}).get("size_bytes", info.get("virtualSizeBytes", 0))
    if not logical_size or logical_size > int(opts.disk_size) * 1024**3:
        fail("boot volume is smaller than the authenticated logical disk, or geometry is missing")
    if not caps:
        fail("selected image lacks an authenticated driver inventory required for cloud preflight")
    if caps.get("kernel_options", {}).get("CONFIG_EFI") != "y":
        fail("image does not advertise EFI support")
    for driver in (["virtio_pci", "virtio_scsi", "virtio_net"] if opts.provider == "gcp" else ["nvme", "ena"]):
        for stage in ("initrd", "runtime"):
            if driver not in caps.get("builtin_drivers", []) and driver not in caps.get("stages", {}).get(stage, {}).get("modules", {}):
                fail(f"image lacks {driver} in {stage}")

    pointer = config_mode == "bundle" or bool(opts.config_signing_key) or config_payload.stat().st_size > 15000
    if pointer and opts.provider == "gcp":
        if "aos.config-bundle/v1" not in protocols:
            fail("GCP pointer delivery requires a bundle-capable guest; use smaller unsigned inline input on this image")
        if not opts.signer:
            fail("GCP pointer delivery requires --url-signer (an existing signing service account)")

    intent: dict[str, object] = {
        "preparation": "aos.cloud-vm/v1", "provider": opts.provider, "name": opts.name,
        "project": opts.project, "account": opts.account, "region": opts.region, "zone": opts.zone,
        "network": opts.network, "subnet": opts.subnet, "bucket": opts.bucket, "machine": opts.machine_type,
        "disk": opts.disk_size, "source": image_sha, "config": config_sha, "cidr": opts.ssh_cidr,
        "private": "true" if opts.private_access else "false", "architecture": opts.architecture,
        "securityGroup": opts.existing_security_group, "spot": opts.spot,
        "shutdownAfterSeconds": shutdown_seconds, "schedulerRole": opts.scheduler_role,
    }
    intent_bytes = (json.dumps(intent, indent=2) + "\n").encode("utf-8")
    (store.state_dir / "intent.json").write_bytes(intent_bytes)
    identity = sha256_bytes(intent_bytes)

    store.init_or_verify_identity(intent, identity)
    if opts.image_state_dir:
        store.apply_image_state_dir(opts.image_state_dir)

    resource_name = f"{opts.name}-{identity[:12]}"
    object_prefix = f"aos-cloud-vm/{resource_name}"
    return LaunchPlan(
        intent=intent,
        identity=identity,
        resource_name=resource_name,
        object_prefix=object_prefix,
        selection=selection,
        config_mode=config_mode,
        config_sha=config_sha,
        pointer=pointer,
        shutdown_seconds=shutdown_seconds,
    )


def prepare_disk(opts: Options, store: StateStore, selection: list[str]) -> None:
    dl_path, raw_path = store.state_dir / "image.download", store.state_dir / "disk.raw"
    run_cmd([opts.aos, "image", "download", *selection, "--output", str(dl_path)])
    compression = json.loads((store.state_dir / "image-selection.json").read_text(encoding="utf-8")).get("compression", "")
    if compression == "zstd":
        need("zstd")
        run_cmd(["zstd", "-d", "-f", str(dl_path), "-o", str(raw_path)])
    elif compression == "xz":
        need("xz")
        with raw_path.open("wb") as output_file:
            result = subprocess.run(["xz", "-d", "-q", "-c", "--", str(dl_path)], stdout=output_file, check=False)
        if result.returncode != 0:
            fail("xz decompression failed")
    elif compression == "none":
        run_cmd(["cp", "--sparse=always", str(dl_path), str(raw_path)])
    else:
        fail("unsupported authenticated raw compression")
    info = json.loads((store.state_dir / "image-info.json").read_text(encoding="utf-8"))
    expected = info.get("disk", {}).get("logical", {}).get("sha256") or info.get("logicalDiskSha256")
    if not expected or sha256_file(raw_path) != str(expected).removeprefix("sha256:"):
        fail("decompressed logical disk hash mismatch")
    need("sgdisk")
    run_cmd(["truncate", "-s", f"{opts.disk_size}G", str(raw_path)])
    run_cmd(["sgdisk", "-e", str(raw_path)], capture=True)
    store.record("prepared_sha256", sha256_file(raw_path))


def freeze_launch(opts: Options, store: StateStore, plan: LaunchPlan) -> None:
    if not store.field("launch_token"):
        state = store.read_state()
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        deadline = now + datetime.timedelta(seconds=plan.shutdown_seconds)
        state.update(
            launch_token=str(uuid.uuid4()),
            launch_phase="prepared",
            user_data_sha256="",
            config_url_expires_epoch="",
            payload_sha256="",
            deadline=deadline.strftime("%Y-%m-%dT%H:%M:%SZ") if plan.shutdown_seconds else "",
            deadline_epoch=int(deadline.timestamp()) if plan.shutdown_seconds else "",
        )
        write_json_atomic(store.state_path, state)
    launch_cfg = store.state_dir / "launch-config"
    if not store.field("payload_sha256"):
        render_config(
            store.state_dir,
            launch_cfg,
            banner_notice(opts, plan.shutdown_seconds, store.field("deadline")),
        )
        store.record("payload_sha256", sha256_file(launch_cfg))
    if not launch_cfg.is_file() or sha256_file(launch_cfg) != store.field("payload_sha256"):
        fail("frozen launch configuration is missing or modified")
    if plan.shutdown_seconds > 0 and int(store.field("deadline_epoch")) <= int(time.time()) + 30:
        fail("launch deadline has elapsed or is too near; this attempt cannot be extended")
    plan.config_sha = store.field("payload_sha256")


def publish_config(opts: Options, store: StateStore, plan: LaunchPlan, provider: object) -> None:
    user_data, launch_cfg = store.state_dir / "user-data", store.state_dir / "launch-config"
    if store.field("user_data_sha256"):
        if not user_data.is_file() or sha256_file(user_data) != store.field("user_data_sha256"):
            fail("frozen launch metadata is missing or modified")
        if plan.pointer and int(store.field("config_url_expires_epoch")) <= int(time.time()) + 30:
            fail("signed launch metadata has expired; this attempt cannot be retried with different user-data")
        return
    if not plan.pointer:
        shutil.copyfile(launch_cfg, user_data)
        store.record("user_data_sha256", sha256_file(user_data))
        return

    obj = f"{plan.object_prefix}/config-{plan.config_sha}"
    sig_path = store.state_dir / "launch-config.sig"
    if opts.config_signing_key:
        need("ssh-keygen")
        sig_path.unlink(missing_ok=True)
        run_cmd(["ssh-keygen", "-Y", "sign", "-f", opts.config_signing_key, "-n", "aos-config", str(launch_cfg)])

    url, sig_url = provider.upload_and_sign_config(launch_cfg, sig_path, obj)

    doc: dict[str, str] = (
        {"schema": "aos.config-bundle-pointer/v1", "url": url, "sha256": plan.config_sha, "entrypoint": "_aos_cloud/entry.nix"}
        if plan.config_mode == "bundle"
        else {"host_nix_url": url, "sha256": plan.config_sha}
    )
    if sig_url:
        doc["sig_url"] = sig_url
    user_data.write_text(json.dumps(doc), encoding="utf-8")
    store.record("config_url_expires_epoch", str(int(time.time()) + int(opts.config_url_ttl)))
    store.record("user_data_sha256", sha256_file(user_data))
