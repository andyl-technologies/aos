# Fleet test script extracted from tests/fleet/apm-system-upgrade.nix.
# Embedded via builtins.readFile after tool and store path exports.

import base64
import json
import pathlib
import shlex


def service_units(machine, pattern):
    command = (
        "systemctl list-unit-files --type=service --no-legend --no-pager "
        + shlex.quote(pattern)
        + " | awk '{print $1}'"
    )
    return [unit for unit in machine.succeed(command).splitlines() if unit]


def service_unit_for(machine, executable):
    command = (
        "for unit in $(systemctl list-unit-files --type=service "
        "--no-legend --no-pager '*.service' | awk '{print $1}'); do "
        "if systemctl cat \"$unit\" | grep -Fq -- "
        + shlex.quote(executable)
        + "; then printf '%s\\n' \"$unit\"; fi; done"
    )
    units = [unit for unit in machine.succeed(command).splitlines() if unit]
    assert len(units) == 1, (executable, units)
    return units[0]


# -- Initial two-axis state and running-system baseline -----------------
target.wait_until_succeeds("test -S /run/dbus/system_bus_socket", timeout=120)
target.wait_until_succeeds("curl -sf http://127.0.0.1:8000/", timeout=120)
http_unit = service_unit_for(target, TEST_HTTP_SERVER)
image_before = json.loads(
    target.succeed("cat /var/lib/profiles/image/state.json")
)
assert image_before["schema"] == "aos.image-generation-state/v1", image_before
assert image_before["running"] == 1, image_before
# This direct-kernel harness does not pass through sd-boot, so it cannot
# produce boot-success evidence that clears the seeded pending marker.
assert image_before.get("pending") == 1, image_before
assert len(image_before["generations"]) == 1, image_before

config_before = json.loads(
    target.succeed("cat /var/lib/profiles/system/state.json")
)
assert config_before["current_generation"] == 1, config_before
assert config_before["next_generation"] == 2, config_before
assert target.succeed("readlink /var/lib/profiles/system/current").strip() == "gen-1"

# The initial typed policy omits the generation-2 endpoint and tunable.
nftd_before = target.succeed(
    "nft list ruleset"
)
assert "8443" not in nftd_before, "gen-1 should not yet open port 8443"

# gen-2-only surfaces are absent on gen-1.
target.fail("test -e /etc/aos/upgrade-test/marker.conf")
assert service_units(target, "aos-upgrade-test-marker.service") == []
removed_units = service_units(target, "aos-upgrade-removed.service")
assert len(removed_units) == 1, removed_units
target.succeed(f"systemctl is-active {shlex.quote(removed_units[0])}")
target.fail("test -e /run/removed-stop-ran")

# gen-1 has no tcp_keepalive_time drop-in → the kernel default (7200).
baseline_keepalive = target.succeed(
    "cat /proc/sys/net/ipv4/tcp_keepalive_time"
).strip()
assert baseline_keepalive == "7200", (
    f"unexpected baseline keepalive {baseline_keepalive!r}"
)

http_pid_before = int(target.succeed(
    f"systemctl show -p MainPID --value {shlex.quote(http_unit)}"
).strip())
dbus_pid_before = int(target.succeed(
    "systemctl show -p MainPID --value dbus.service"
).strip())
assert dbus_pid_before > 0, "dbus.service has no MainPID before upgrade"

# -- Stage deliberately incomplete system registry metadata -------------
# /etc/apm/registries.d/<name>.toml for the config + the package TOML in
# the system cache dir /var/lib/apm/remote/<name>/packages/<letter>/.
# (apm reads system-scope registries from these paths; package "aos" →
# letter dir "a".) /var/lib is persistent; /etc/apm is the live overlay,
# written before the upgrade reads it.
package_toml_b64 = base64.b64encode(
    pathlib.Path(SERVER_PKG_TOML).read_bytes()
).decode()

# The registry config (registries.d/*.toml) is simple, shell-safe text —
# write it with a quoted heredoc. Its url is never fetched (the package is
# pre-staged in the cache dir) but it must be `enabled` so
# `config.enabled_registries()` surfaces it.
target.succeed(
    "set -eu\n"
    "mkdir -p /etc/apm/registries.d /var/lib/apm/remote/test-reg/packages/a\n"
    "cat > /etc/apm/registries.d/test-reg.toml <<'EOF'\n"
    "[registry]\n"
    'name = "test-reg"\n'
    'url = "file:///var/lib/apm/remote/test-reg"\n'
    "priority = 500\n"
    "enabled = true\n"
    "\n"
    "[registry.signing]\n"
    "required = false\n"
    "EOF\n"
    f"echo {package_toml_b64} | base64 -d > /var/lib/apm/remote/test-reg/packages/a/aos.toml\n"
)

# The closure is valid and present, isolating the refusal to missing OTA
# metadata rather than a download or Nix database failure.
target.succeed(
    "systemctl is-active aos-host-store-seed.service\n"
    f"{MOUNTPOINT} -q /nix/var/nix/gcroots/aos-profiles\n"
    f"test \"$({STAT} -c %d:%i /var/lib/profiles)\" = "
    f"\"$({STAT} -c %d:%i /nix/var/nix/gcroots/aos-profiles)\"\n"
    f"{NIX_STORE} --check-validity '{SERVER2_TOP}'\n",
    timeout=120,
)

# -- Dry-run resolves the different image version -----------------------
# upgrade_system prints "Current sysroot: aos 0.1.0 ..." and "Upgrade
# available: aos 0.1.0 -> test-2"; both version strings are the
# unambiguous signal the test-2 entry was recognised.
out = target.succeed(
    f"HOME=/tmp {APM} image upgrade --dry-run 2>&1",
    timeout=120,
)
assert "test-2" in out, f"dry-run did not surface the test-2 target: {out!r}"
assert "0.1.0" in out, f"dry-run did not name the current 0.1.0 gen: {out!r}"

# -- Real operation refuses the incomplete image before mutation --------
target.succeed(
    f"if HOME=/tmp {APM} image upgrade --yes "
    "> /tmp/apm-system-upgrade.out 2>&1; then exit 1; fi",
    timeout=300,
)
out = target.succeed("cat /tmp/apm-system-upgrade.out")
print("=== rejected apm image upgrade output ===\n" + out)
assert "no authenticated raw delivery" in out, out

image_after = json.loads(
    target.succeed("cat /var/lib/profiles/image/state.json")
)
config_after = json.loads(
    target.succeed("cat /var/lib/profiles/system/state.json")
)
assert image_after == image_before, (image_before, image_after)
assert config_after == config_before, (config_before, config_after)
target.succeed("test -e /var/lib/profiles/system/current")

# No live configuration surface or daemon changed as a side effect.
target.fail("test -e /etc/aos/upgrade-test/marker.conf")
assert service_units(target, "aos-upgrade-test-marker.service") == []
target.succeed(f"systemctl is-active {shlex.quote(removed_units[0])}")
target.fail("test -e /run/removed-stop-ran")
assert target.succeed("nft list ruleset") == nftd_before
assert target.succeed(
    "cat /proc/sys/net/ipv4/tcp_keepalive_time"
).strip() == baseline_keepalive
assert int(target.succeed(
    f"systemctl show -p MainPID --value {shlex.quote(http_unit)}"
).strip()) == http_pid_before
assert int(target.succeed(
    "systemctl show -p MainPID --value dbus.service"
).strip()) == dbus_pid_before
failed = [
    line
    for line in target.succeed("systemctl --failed --no-legend").splitlines()
    if line.strip() and "aos-registry-sync.service" not in line
]
assert not failed, f"failed units after rejected upgrade: {failed!r}"
