# Fleet test script extracted from tests/fleet/on-host-config-eval.nix.
# Embedded via builtins.readFile after tool and store path exports.

import base64
import json

PROFILE = "/var/lib/profiles/system"


def current(machine):
    value = json.loads(machine.succeed(
        f"{RUNTIME} deployment-current --profile {PROFILE} --committed-during-recovery"
    ))["generation"]
    assert isinstance(value, int) and value > 0, value
    directory = f"{PROFILE}/gen-{value}"
    marker = json.loads(machine.succeed(f"cat {directory}/native-deployment.json"))
    descriptor = json.loads(machine.succeed(f"cat {directory}/evaluation.json"))
    assert marker["profile_generation"] == value, marker
    assert descriptor["schema"] == "aos.package.evaluation-input", descriptor
    assert descriptor["scope"] == ["profile", "system"], descriptor
    assert descriptor["library"].startswith("/nix/store/"), descriptor
    machine.succeed(f"test -s {PROFILE}/deployment/generations.journal")
    machine.succeed(f"test -s {PROFILE}/deployment/effects.journal")
    for source in descriptor["configuration"] + descriptor["runtimeConfiguration"]:
        assert source.startswith("/nix/store/"), source
        machine.succeed(f"test -f {source}")
    return value, marker, descriptor


def wait_for_activation(machine):
    machine.wait_until_succeeds(
        "systemctl is-active --quiet aos-activate.service", timeout=300
    )
    machine.succeed("systemctl is-active --quiet multi-user.target")
    return current(machine)


def assert_live(value):
    runtime.wait_until_succeeds(
        f'test "$(cat /etc/hostname)" = runtime-{value}', timeout=60
    )
    runtime.succeed(f'test "$(cat /etc/runtime-config/runtime.conf)" = generation={value}')
    runtime.succeed('test "$(id -u runtime-config)" = 976')
    runtime.succeed('test "$(id -g runtime-config)" = 976')
    runtime.succeed("systemctl is-active --quiet runtime-config-host.service")
    runtime.succeed(f'test "$(cat /run/runtime-config-host-service)" = {value}')
    runtime.succeed("systemctl is-active --quiet aos-test-agent.service")


def write_source(machine, directory, source):
    encoded = base64.b64encode(source.encode()).decode()
    machine.succeed(f"mkdir -p {directory}; printf '%s' {encoded} | base64 -d > {directory}/host.nix")


# An empty operator worktree still evaluates the retained authored baseline.
wait_for_activation(image_default)
image_default.succeed("mkdir -p /run/empty-runtime-modules")
preview = json.loads(image_default.succeed(
    f"{APM} --json switch --dry-run --worktree /run/empty-runtime-modules "
    "--eval-root /run/runtime-image-default-preview", timeout=300
))
assert preview["added"] == [] and preview["removed"] == [], preview
image_default.succeed(
    f"{APM} switch --worktree /run/empty-runtime-modules "
    "--eval-root /run/runtime-image-default-switch", timeout=300
)

first, first_marker, first_descriptor = wait_for_activation(runtime)
controller = dict(line.split("=", 1) for line in runtime.succeed(
    "systemctl show aos-activate.service "
    "--property=Type --property=MemoryMax --property=MemoryHigh "
    "--property=TasksMax --property=PrivateTmp --property=ProtectSystem "
    "--property=NoNewPrivileges --property=KillMode --property=LimitCORE"
).splitlines())
assert controller["Type"] == "oneshot", controller
assert controller["MemoryMax"] == str(2 * 1024 * 1024 * 1024), controller
assert controller["MemoryHigh"] == str(1536 * 1024 * 1024), controller
assert controller["TasksMax"] == "4096", controller
assert controller["PrivateTmp"] == "yes", controller
# The native controller dispatches admitted host mutations, so its
# process policy must permit those effects rather than sandbox them away.
assert controller["ProtectSystem"] == "no", controller
assert controller["NoNewPrivileges"] == "no", controller
assert controller["KillMode"] == "control-group", controller
assert controller["LimitCORE"] == "0", controller
assert_live("one")
assert first_descriptor["runtimeConfiguration"], first_descriptor
runtime.fail(f"{GREP} -q MIIDHzCCAgeg /etc/ssl/certs/ca-certificates.crt")
boot = runtime.succeed("cat /proc/sys/kernel/random/boot_id").strip()
image = runtime.succeed("cat /var/lib/profiles/image/state.json")

# Equal-priority authored definitions fail before any live reconciliation.
write_source(runtime, "/run/runtime-conflict", """{
  imports = [
    { aos.networking.hostName = "conflict-one"; }
    { aos.networking.hostName = "conflict-two"; }
  ];
}""")
status, stdout, stderr = runtime.execute(
    f"{APM} switch --worktree /run/runtime-conflict "
    "--eval-root /run/runtime-conflict-eval", timeout=300
)
assert status != 0, (stdout, stderr)
assert "conflict" in (stdout + stderr).lower(), (stdout, stderr)
assert current(runtime)[1] == first_marker
assert_live("one")

write_source(runtime, "/run/runtime-two", SECOND_SOURCE)
command = f"{APM} --json switch --dry-run --worktree /run/runtime-two"
preview_one = json.loads(runtime.succeed(
    command + " --eval-root /run/runtime-preview-one", timeout=300
))
preview_two = json.loads(runtime.succeed(
    command + " --eval-root /run/runtime-preview-two", timeout=300
))
assert preview_one == preview_two, (preview_one, preview_two)
assert preview_one["before"] == first_marker["content"], preview_one
assert preview_one["after"] != preview_one["before"], preview_one
assert preview_one["changed"] or preview_one["added"], preview_one
assert current(runtime)[1] == first_marker
assert_live("one")

runtime.succeed(
    f"{APM} switch --worktree /run/runtime-two --eval-root /run/runtime-switch", timeout=300
)
second, second_marker, second_descriptor = current(runtime)
assert second != first and second_marker["sequence"] > first_marker["sequence"]
assert second_marker["content"] == preview_one["after"], second_marker
assert second_descriptor["library"] == first_descriptor["library"]
assert second_descriptor["runtimeConfiguration"] != first_descriptor["runtimeConfiguration"]
assert_live("two")
ca_paths = ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs/ca-bundle.crt", "/etc/pki/tls/certs/ca-bundle.crt"]
for path in ca_paths:
    runtime.succeed(f"{GREP} -q MIIDHzCCAgeg {path}")
runtime.succeed(f"{CMP} {ca_paths[0]} {ca_paths[1]}")
runtime.succeed(f"{CMP} {ca_paths[0]} {ca_paths[2]}")

# Rollback reconciles the original authenticated descriptor into a new publication.
runtime.succeed(f"{APM} config rollback --generation {first}", timeout=300)
rolled, rolled_marker, rolled_descriptor = current(runtime)
assert rolled not in (first, second)
assert rolled_marker["sequence"] > second_marker["sequence"]
assert rolled_marker["content"] == first_marker["content"]
assert rolled_descriptor == first_descriptor
assert runtime.succeed("cat /var/lib/profiles/image/state.json") == image
assert runtime.succeed("cat /proc/sys/kernel/random/boot_id").strip() == boot
assert_live("one")
for path in ca_paths:
    runtime.fail(f"{GREP} -q MIIDHzCCAgeg {path}")

# Boot reconciles committed operator sources, even after metadata disappears.
for reboot in (runtime.reboot, runtime.reboot_without_metadata):
    reboot()
    _, marker, descriptor = wait_for_activation(runtime)
    assert marker["content"] == first_marker["content"]
    assert descriptor == first_descriptor
    assert_live("one")
runtime.succeed("test ! -e /run/aos-metadata")
runtime.succeed("systemctl restart aos-activate.service", timeout=300)
assert current(runtime)[1]["content"] == first_marker["content"]
assert_live("one")
