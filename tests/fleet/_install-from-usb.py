# Fleet test script extracted from tests/fleet/install-from-usb.nix.
# Embedded via builtins.readFile after TARGET_DEVICE export.

import json
import shlex
import time
from pathlib import Path

# ════ Installed system ════════════════════════════════════════════
# The agent handshake already proves the installer wrote the disk and
# handed the next boot to it: the agent only exists in the release image.
target.succeed("systemctl is-active multi-user.target")

# The immutable root comes from the installed virtio disk, not the stick.
root_source = target.succeed("findmnt -no SOURCE /").strip()
assert root_source == "/dev/mapper/root", root_source
layout = json.loads(target.succeed(
    f"lsblk --json -o NAME,PARTLABEL,TYPE {shlex.quote(TARGET_DEVICE)}"
))
labels = {
    child.get("partlabel")
    for child in layout["blockdevices"][0].get("children", [])
}
for label in ["ESP", "root-a", "root-a-hash", "root-b", "root-b-hash", "var", "swap"]:
    assert label in labels, (label, labels)
assert "aos-provenance-operator-v1" in labels, labels

# First boot provisioned storage from the stick's host.nix: the operator
# provenance marker above records the source, and var honors its size.
var_bytes = int(target.succeed(
    "lsblk -bno SIZE /dev/disk/by-partlabel/var"
).strip())
assert var_bytes >= 6 * 1024 ** 3, var_bytes

# The stick is still attached and unchanged: one AOS-META device, and
# the payload partition was never written by the installed system.
target.succeed("test \"$(blkid -c /dev/null -o device -t LABEL=AOS-META | wc -l)\" = 1")
target.succeed("test -b /dev/disk/by-partlabel/aos-payload")
target.fail(
    f"blkid -c /dev/null -o device -t PARTLABEL=ESP | grep -v \"$(readlink -f {shlex.quote(TARGET_DEVICE)})\""
)

# ════ Refused installation ════════════════════════════════════════
serial_log = Path(refused.serial_log_path)
deadline = time.monotonic() + 900
transcript = ""
expected = "does not enable unattended installation"
while time.monotonic() < deadline:
    if serial_log.exists():
        transcript = serial_log.read_text(errors="replace")
        if expected in transcript:
            break
    time.sleep(2)
assert expected in transcript, transcript[-8000:]
assert "no reboot will occur" in transcript, transcript[-8000:]
assert "writing the release image" not in transcript, transcript[-8000:]
assert "erasing the target disk in" not in transcript, transcript[-8000:]
assert "Switching root" not in transcript, transcript[-8000:]
