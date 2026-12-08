"""State-directory persistence and identity verification for aos-cloud-vm."""

from __future__ import annotations

import datetime
import hashlib
import json
from pathlib import Path

from cli import Options, fail

EPHEMERAL_KEYS = (
    "instance_id",
    "launch_token",
    "launch_phase",
    "deadline",
    "deadline_epoch",
    "payload_sha256",
    "user_data_sha256",
    "config_url_expires_epoch",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def write_json_atomic(path: Path, data: object) -> None:
    tmp = path.with_suffix(".new")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def parse_iso_epoch(timestamp: str) -> int:
    normalized = timestamp[:-1] + "+00:00" if timestamp.endswith("Z") else timestamp
    return int(datetime.datetime.fromisoformat(normalized).timestamp())


class StateStore:
    """Manages atomic reads/writes to the deployment's `resources.json` record."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        self.state_path = state_dir / "resources.json"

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

    def vm_owner(self) -> str:
        token = self.field("launch_token")
        return f"aos.cloud-vm/v1 {self.field('identity')}" + (f" {token}" if token else "")

    def load_state(self, opts: Options) -> None:
        if not self.state_path.is_file():
            fail("no resource record exists")
        if (
            self.field("schema") != "aos.cloud-vm/v1"
            or self.field("provider") != opts.provider
            or self.field("name") != opts.name
        ):
            fail("resource record belongs to another deployment")
        for attr in ("project", "account", "region", "zone", "network", "subnet", "bucket"):
            setattr(opts, attr, self.field(attr))

    def init_or_verify_identity(self, intent: dict[str, object], identity: str) -> None:
        if self.state_path.exists():
            if self.field("identity") != identity:
                fail("state directory has different source/preparation identity; choose another directory")
        else:
            write_json_atomic(self.state_path, dict(intent, schema="aos.cloud-vm/v1", identity=identity))

    def apply_image_state_dir(self, image_state_dir: str) -> None:
        source_state = Path(image_state_dir) / "resources.json"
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

    def remove_launch_files(self) -> None:
        for name in ("launch-config", "launch-config.sig", "user-data"):
            (self.state_dir / name).unlink(missing_ok=True)
