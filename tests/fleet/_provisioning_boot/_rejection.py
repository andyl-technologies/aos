# Fail-closed initrd rejection checks for provisioning-boot.
# Embedded via builtins.readFile after _common.py and _layouts.py.


def assert_rejected_initrd_boot(machine, wait_marker, login_banner, description):
    """Requires a machine to fail in initrd before any GPT mutation occurs."""
    log_path = Path(machine.serial_log_path)
    deadline = time.monotonic() + 120
    log_text = ""
    while time.monotonic() < deadline:
        if log_path.exists():
            log_text = log_path.read_text(errors="replace")
            if wait_marker in log_text or "erofs (device" in log_text:
                break
        time.sleep(1)
    assert "erofs (device" in log_text, (
        f"{description} did not reach a settled initrd failure"
    )
    assert login_banner not in log_text, (
        f"{description} unexpectedly reached the stage-2 system"
    )
    gpt = subprocess.run(
        ["sgdisk", "-p", machine.disk_copy],
        check=True,
        text=True,
        capture_output=True,
    ).stdout
    assert "aos-provenance" not in gpt
    assert "aos-provisioning" not in gpt
    assert re.search(r"\\bvar\\b", gpt) is None


# Present but malformed host.nix fails before GPT mutation. These machines
# intentionally never reach the guest agent, so inspect their serial logs
# and writable disk copies from the host-side driver.
assert_rejected_initrd_boot(
    invalid,
    "restricted provisioning evaluation failed",
    "invalid login:",
    "JSON provisioning input",
)
assert_rejected_initrd_boot(
    signed_invalid,
    "authorizing signed host.nix",
    "signed_invalid login:",
    "unsigned signed-policy input",
)

# A crash-observable pending marker refuses automatic replay. Relabel the
# committed marker, reboot, and require the initrd diagnostic with no
# stage-2 agent.
root_disk = node.succeed(
    f"{LSBLK} -ndo PKNAME {root_dev}"
).strip()
marker_number = node.succeed(
    f"cat /sys/class/block/{marker_dev.rsplit('/', 1)[-1]}/partition"
).strip()
node.succeed(
    f"{SFDISK} --part-label /dev/{root_disk} "
    f"{marker_number} aos-provisioning-pending-v1"
)
node.reboot_expect_rejected(
    settle=30,
    markers=["pending provisioning marker found"],
)
