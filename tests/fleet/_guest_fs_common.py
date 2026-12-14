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


def guest_service_units(machine, pattern):
    """List matching systemd service unit files on a guest machine."""
    command = (
        "systemctl list-unit-files --type=service --no-legend --no-pager "
        + shlex.quote(pattern)
        + " | awk '{print $1}'"
    )
    return [unit for unit in machine.succeed(command).splitlines() if unit]


def guest_service_unit_for(machine, executable, pattern="*.service"):
    """Locate the unique systemd service unit referencing an executable."""
    command = (
        "for unit in $(systemctl list-unit-files --type=service "
        "--no-legend --no-pager "
        + shlex.quote(pattern)
        + " | awk '{print $1}'); do "
        'if systemctl cat "$unit" | grep -Fq -- '
        + shlex.quote(executable)
        + '; then printf \'%s\\n\' "$unit"; fi; done'
    )
    units = [unit for unit in machine.succeed(command).splitlines() if unit]
    assert len(units) == 1, (executable, units)
    return units[0]
