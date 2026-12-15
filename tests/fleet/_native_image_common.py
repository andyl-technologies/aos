"""Shared image-state, UKI path, and guest-command helpers for native image tests."""

from __future__ import annotations

import base64
import json
import re
import shlex
from typing import Any, Callable


IMAGE_STATE = "/var/lib/profiles/image/state.json"


def read_bounded_json(
    runtime: Any,
    coreutils: str,
    path: str,
    *,
    limit: int = 1048576,
    error_prefix: str = "image acceptance",
) -> dict[str, Any]:
    """Reads a bounded JSON object document from a guest path."""
    document = runtime.succeed(
        f"{coreutils}/head --bytes={limit + 1} {shlex.quote(path)}"
    )
    if len(document.encode()) > limit:
        raise RuntimeError(f"{error_prefix} document exceeds its boundary")
    value = json.loads(document)
    if not isinstance(value, dict):
        raise RuntimeError(f"{error_prefix} expected a document object")
    return value


def read_image_state(
    read_json_fn: Callable[[str], dict[str, Any]],
    *,
    error_message: str = "unexpected native image index",
) -> dict[str, Any]:
    """Reads and validates the durable native image generation index."""
    state = read_json_fn(IMAGE_STATE)
    if state.get("schema") != "aos.image-generation-state/v1":
        raise RuntimeError(error_message)
    return state


def select_generation(state: dict[str, Any], number: int) -> dict[str, Any]:
    """Selects one exact retained image generation by generation number."""
    matches = [record for record in state["generations"] if record["number"] == number]
    if len(matches) != 1:
        raise RuntimeError("image generation is absent or repeated")
    return matches[0]


def select_active_image_record(
    state: dict[str, Any], toplevel: str
) -> dict[str, Any]:
    """Selects the unique non-retired image entitlement for a toplevel path."""
    rows = [
        record
        for record in state["generations"]
        if record["toplevel"] == toplevel
        and not record["boot_provider_state"]["evidence"].get("retired", False)
    ]
    if len(rows) != 1:
        raise RuntimeError("image flight has no unique non-retired image entitlement")
    return rows[0]


def resolve_uki_source_path(
    relative: str,
    *,
    profile_root: str = "/var/lib/profiles/image",
    boot_root: str = "/boot",
    error_message: str = "candidate payload source is outside its canonical namespace",
) -> str:
    """Resolves a relative UKI payload path within its owned profile or boot namespace."""
    if re.fullmatch(r"candidates/[1-9][0-9]*/candidate\.efi", relative):
        return f"{profile_root}/{relative}"
    if re.fullmatch(r"EFI/Linux/[^/\x00]+\.efi", relative):
        return f"{boot_root}/{relative}"
    raise RuntimeError(error_message)


def stable_entry_name(path: str) -> str:
    """Normalizes a counted UKI filename to its firmware selection ID."""
    name = path.rsplit("/", 1)[-1]
    return re.sub(r"\+[0-9]+(?:-[0-9]+)?(?=\.efi$)", "", name)


def build_b64_python_launcher(program: str, label: str) -> str:
    """Encodes a Python source snippet into a one-line base64 exec launcher."""
    encoded = base64.b64encode(program.encode()).decode()
    return (
        "import base64;exec(compile(base64.b64decode("
        + repr(encoded)
        + "),"
        + repr(label)
        + ",'exec'))"
    )


def run_guest_python(
    runtime: Any,
    python: str,
    program: str,
    label: str,
    request: dict[str, Any],
) -> Any:
    """Executes an embedded guest Python program with a JSON request and parses JSON output."""
    launcher = build_b64_python_launcher(program, label)
    return json.loads(
        runtime.succeed(
            f"{python} -c {shlex.quote(launcher)} {shlex.quote(json.dumps(request))}"
        )
    )


def write_guest_file_b64(
    runtime: Any, coreutils: str, path: str, content: str
) -> None:
    """Writes UTF-8 text to a guest path via base64 using an explicit coreutils bin dir."""
    encoded = base64.b64encode(content.encode()).decode()
    runtime.succeed(
        f"printf %s {shlex.quote(encoded)} | {coreutils}/base64 -d > {shlex.quote(path)}"
    )
