"""Persistent home directories fleet test script."""

import json

PROFILE = "/var/lib/profiles/system"


def wait_for_activation(machine):
    machine.wait_until_succeeds(
        "systemctl is-active --quiet aos-activate.service", timeout=300
    )
    generation = json.loads(
        machine.succeed(
            f"{RUNTIME} deployment-current --profile {PROFILE} --committed-during-recovery"
        )
    )["generation"]
    assert isinstance(generation, int) and generation > 0, generation
    directory = f"{PROFILE}/gen-{generation}"
    # Parse the complete documents in the guest; send only the fields
    # checked here over the bounded guest command transport.
    marker = json.loads(
        machine.succeed(
            f"{JQ} -c '{{profile_generation}}' {directory}/native-deployment.json"
        )
    )
    descriptor = json.loads(
        machine.succeed(
            f"{JQ} -c '{{schema}}' {directory}/evaluation.json"
        )
    )
    assert marker["profile_generation"] == generation, marker
    assert descriptor["schema"] == "aos.package.evaluation-input", descriptor
    machine.succeed(f"test -s {PROFILE}/deployment/generations.journal")
    machine.succeed(f"test -s {PROFILE}/deployment/effects.journal")
    machine.wait_for_unit("multi-user.target", timeout=300)


def diagnostics(machine):
    return machine.succeed(
        "systemctl --failed --no-legend --no-pager; "
        "cat /proc/mounts; "
        "ls -la /var/home /var/roothome /home /root 2>&1; "
        "journalctl -u home.mount -u root.mount -u aos-homes.service "
        "--no-pager --output=cat 2>&1 | tail -n 40"
    )


def assert_homes_bound(machine):
    mounts = machine.succeed("cat /proc/mounts")
    assert " /root " in mounts, f"/root is not bound:\n{diagnostics(machine)}"
    assert " /home " in mounts, f"/home is not bound:\n{diagnostics(machine)}"


wait_for_activation(workstation)
assert_homes_bound(workstation)

# The activation transaction rendered the account, its home, and the
# skeleton copy without a reboot.
passwd = workstation.succeed("getent passwd alice").strip()
assert passwd.endswith(f":/var/home/alice:{BASH}"), passwd
ownership = workstation.succeed("stat -c '%U:%G %a' /home/alice").strip()
assert ownership == "alice:alice 700", (
    f"/home/alice ownership {ownership!r}:\n{diagnostics(workstation)}"
)
skel_owner = workstation.succeed("stat -c %U /home/alice/.bashrc").strip()
assert skel_owner == "alice", f".bashrc is owned by {skel_owner}"

# Write through /home as the account and through /root as root; both
# must land on the state volume.
workstation.succeed(
    "systemd-run --wait --quiet --uid=alice --gid=alice "
    "bash -c 'echo persisted > \"$HOME/note\"'"
)
workstation.succeed("test \"$(cat /var/home/alice/note)\" = persisted")
workstation.succeed("test \"$(stat -c %U /var/home/alice/note)\" = alice")
workstation.succeed("echo root-note > /root/note")
workstation.succeed("test \"$(cat /var/roothome/note)\" = root-note")

# The native seed service prepares root's authoring tree on the state volume.
workstation.succeed("test -d /root/.config/apm/registries.d")

# A user's edits survive rerunning the native seed service; existing files
# are retained while missing skeleton files are copied into the home.
workstation.succeed(
    "systemd-run --wait --quiet --uid=alice --gid=alice "
    "bash -c 'echo \"export EDITED=yes\" >> \"$HOME/.bashrc\"'"
)
workstation.succeed("systemctl restart aos-homes.service")
workstation.succeed("grep -q EDITED /home/alice/.bashrc")

workstation.reboot(timeout=600)
wait_for_activation(workstation)
assert_homes_bound(workstation)

workstation.succeed("test \"$(cat /home/alice/note)\" = persisted")
workstation.succeed("test \"$(cat /root/note)\" = root-note")
workstation.succeed("grep -q EDITED /home/alice/.bashrc")
ownership = workstation.succeed("stat -c '%U:%G %a' /home/alice").strip()
assert ownership == "alice:alice 700", ownership
