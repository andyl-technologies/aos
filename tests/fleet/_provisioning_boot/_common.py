# Primary provisioned-boot checks extracted from tests/fleet/_provisioning-boot.py.
# Embedded via builtins.readFile after tool path exports, followed by
# _layouts.py and _rejection.py.

import json
import re
import subprocess
import time
from pathlib import Path


def part_device(machine, label):
    return machine.succeed(f"readlink -f /dev/disk/by-partlabel/{label}").strip()


def part_sectors(machine, device):
    return int(machine.succeed(f"cat /sys/class/block/{device.rsplit('/', 1)[-1]}/size"))


# Reaching the agent handshake proves the complete provisioned boot:
# UEFI -> sd-boot -> UKI -> systemd initrd -> aos-repart (carve swap/var)
# -> mount-var -> aos-config-seed (empty /etc lower) -> overlays ->
# switch-root -> stage-2 -> baked aos-test-agent.service answered.
node.succeed("systemctl is-active multi-user.target")
node.wait_for_unit("aos-ability-host-receiver.service", timeout=120)
if node.succeed(
    "if test -s /run/aos/manifest.json; then echo present; else echo missing; fi"
).strip() != "present":
    eval_log = node.succeed(
        "journalctl -u aos-eval.service -u aos-ability-host-receiver.service "
        "--no-pager --output=cat"
    ).strip()
    raise AssertionError(
        "full host.nix evaluation did not emit a manifest:\n"
        f"{eval_log}"
    )
node.succeed("test ! -e /run/aos-metadata")

checkpoint = json.loads(
    node.succeed("cat /run/aos/ability-stage-handoff/initrd.json")
)
assert checkpoint["status"] == "ownership-released", checkpoint
boot_id = node.succeed("cat /proc/sys/kernel/random/boot_id").strip()
boot_token = boot_id.replace("-", "")
transaction = f"initrd-{boot_token}"
journal_path = (
    "/var/lib/profiles/image/ability-stage-transactions/initrd/"
    f"{transaction}/execution.journal"
)
journal_hex = node.succeed(
    f"od -An -v -tx1 {journal_path}"
).replace(" ", "").replace("\n", "")
for marker in (
    '"key":"authorize-offline-provisioning"',
    '"output":"network-bootstrap"',
    '"key":"apply-network-bootstrap-provisioning"',
    '"key":"commit-authorized-input-provisioning"',
    '"output":"artifact-resource"',
    '"name":"aos.artifact.content-addressed-object"',
):
    assert marker.encode().hex() in journal_hex, marker

# Identity baked into the image /etc via extendModules.
hostname = node.succeed("cat /etc/hostname").strip()
assert hostname == "node", f"hostname is {hostname!r}, expected 'node'"

# Fleet addresses are assigned in machine-name order, so read the
# driver's assignment instead of hardcoding it.
hosts = node.succeed("cat /etc/hosts")
assert f"{node.ip} node" in hosts, f"/etc/hosts missing fleet entry:\n{hosts}"

# The .network baked by the identity module (MAC-matched) bound the
# fleet IP. The guest has no `ip` tool, so read the kernel's local-route
# trie (/proc/net/fib_trie lists configured addresses) and match the
# address host-side. net.ifnames=0 is baked, so the NIC is eth0.
assert node.ip in node.succeed(
    "cat /proc/net/fib_trie"
), "the baked fleet address was not assigned to any interface"

# The read-only erofs root — the immutable base — is mounted ro.
mounts = node.succeed("cat /proc/mounts")
assert re.search(r"^\S+ / erofs ro\b", mounts, re.M), (
    f"root not mounted as read-only erofs:\n{mounts}"
)

# systemd-repart carved swap + var in the free space after root-a.
# /var is mounted from the repart partition. (A
# reserved root-b slot is future A/B work — see modules/services/repart.nix.)
for label in ("root-a", "swap", "var"):
    node.succeed(f"test -e /dev/disk/by-partlabel/{label}")
root_dev = part_device(node, "root-a")
root_type = node.succeed(
    f"{LSBLK} -no PARTTYPE {root_dev}"
).strip().lower()
assert root_type == "4f68bce3-e8cd-4db1-96e7-fbcaf984b709", (
    f"root-a has non-DPS or wrong-architecture type {root_type!r}"
)

# host.nix requests a fixed 1 GiB swap partition, deliberately
# different from the image's baked 2 GiB default. This proves repart
# consumed authenticated metadata before its first and only disk pass.
swap_dev = part_device(node, "swap")
swap_sectors = part_sectors(node, swap_dev)
assert swap_sectors * 512 == 1073741824, (
    f"swap size is {swap_sectors * 512}, expected host-defined 1 GiB"
)

var_dev = part_device(node, "var")
var_sectors = part_sectors(node, var_dev)
assert f"{var_dev} /var " in mounts, f"/var not mounted from {var_dev}:\n{mounts}"

# No failed units.
failed = node.succeed("systemctl --failed --no-legend").strip()
if failed:
    eval_log = node.succeed(
        "journalctl -u aos-eval.service --no-pager --output=cat"
    ).strip()
    commit_log = node.succeed(
        "journalctl -u aos-image-boot-commit.service --no-pager --output=cat"
    ).strip()
    raise AssertionError(
        f"failed units on provisioned boot: {failed!r}\n"
        f"aos-eval.service journal:\n{eval_log}\n"
        f"aos-image-boot-commit.service journal:\n{commit_log}"
    )

node.succeed("test -e /dev/disk/by-partlabel/aos-provenance-operator-v1")
marker_dev = part_device(node, "aos-provenance-operator-v1")
marker_uuid = node.succeed(
    f"{LSBLK} -ndo PARTUUID {marker_dev}"
).strip()
var_uuid = node.succeed(
    f"{LSBLK} -ndo PARTUUID {var_dev}"
).strip()
assert marker_uuid, "provisioning marker has no AOS-generated UUID"
assert var_uuid, "omitted var UUID was not materialized by AOS"

# A second boot must reacquire and fully evaluate host.nix, while the
# durable marker freezes both host-defined partitions. The restricted
# typed storage observation leaves the committed layout unchanged.
node.reboot()
node.wait_until_succeeds(
    "systemctl is-active multi-user.target", timeout=120
)
node.succeed("test ! -e /run/aos-metadata")
node.succeed("test -s /run/aos/manifest.json")
marker_dev_after = part_device(node, "aos-provenance-operator-v1")
marker_uuid_after = node.succeed(
    f"{LSBLK} -ndo PARTUUID {marker_dev_after}"
).strip()
var_uuid_after = node.succeed(
    f"{LSBLK} -ndo PARTUUID {var_dev}"
).strip()
assert marker_uuid_after == marker_uuid, "marker UUID changed across reboot"
assert var_uuid_after == var_uuid, "derived var UUID changed across reboot"
swap_dev_after = part_device(node, "swap")
var_dev_after = part_device(node, "var")
assert part_sectors(node, swap_dev_after) == swap_sectors, "swap changed after provisioning commit"
assert part_sectors(node, var_dev_after) == var_sectors, "var changed after provisioning commit"
failed = node.succeed("systemctl --failed --no-legend").strip()
assert not failed, f"failed units after provisioned reboot: {failed!r}"

# Detaching metadata after commit must not reopen disk mutation or lose
# runtime configuration. Stage 2 restores only the content-addressed
# input retained by the checked initrd stage.
node.reboot_without_metadata()
node.wait_until_succeeds(
    "systemctl is-active multi-user.target", timeout=120
)
node.succeed("test ! -e /run/aos-metadata")
node.succeed("test -s /run/aos/manifest.json")
swap_dev_outage = part_device(node, "swap")
assert part_sectors(node, swap_dev_outage) == swap_sectors, (
    "metadata outage changed committed swap"
)
