# Shared guest filesystem helpers for tests/fleet/*.nix.
# Embedded via builtins.readFile before each test script after tool path exports.

import base64
import json
import shlex


def guest_read_json(machine, path, *, coreutils=None):
    """Read and decode a JSON file from a guest machine."""
    cat_cmd = f"{coreutils}/cat" if coreutils else "cat"
    return json.loads(machine.succeed(f"{cat_cmd} {shlex.quote(path)}"))


def guest_write_file(machine, path, content, *, coreutils=None, mode=None):
    """Write UTF-8 text content to a path on a guest machine via base64."""
    base64_cmd = f"{coreutils}/base64" if coreutils else "base64"
    encoded = base64.b64encode(content.encode()).decode()
    quoted_path = shlex.quote(path)
    machine.succeed(
        f"printf '%s' {shlex.quote(encoded)} | {base64_cmd} -d > {quoted_path}"
    )
    if mode is not None:
        chmod_cmd = f"{coreutils}/chmod" if coreutils else "chmod"
        machine.succeed(f"{chmod_cmd} {shlex.quote(mode)} {quoted_path}")
