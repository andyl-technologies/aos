# Test script extracted from tests/fleet/secure-boot.nix.
# Embedded via builtins.readFile after _secure_boot_common.py and store path exports.

enroll_and_reboot_enforcing(target, UTIL_LINUX, EFITOOLS, SECURE_BOOT_TEST_KEYS)

# bootctl status exits non-zero on benign warnings while still
# printing the SB state, so don't gate on its exit code.
status = target.succeed("bootctl status 2>&1 || true")
print("=== bootctl status ===\n" + status)
assert "Secure Boot: enabled (user)" in status, (
    f"bootctl does not report enforcing user-mode SB:\n{status}"
)

# The booted UKI carries a db signature (sd-boot loaded it under
# enforcement, the real proof). Ensure the ESP is mounted before flipping
# it rw: /boot is a plain fstab vfat mount pulled by local-fs.target, NOT
# a hard dependency of multi-user.target, so under load a bare `remount,rw`
# can race with an in-flight mount job. `systemctl start boot.mount` is
# synchronous and idempotent.
target.succeed("systemctl start boot.mount")
target.succeed(f"{MOUNT} -o remount,rw /boot")
uki = target.succeed("ls /boot/EFI/Linux/aos-*.efi | head -1").strip()
print(f"UKI: {uki}")

# NEGATIVE — tamper the UKI, reboot, expect firmware rejection.
# Overwrite a stretch in the middle of the PE so the Authenticode
# signature no longer matches.
target.succeed(
    f"dd if=/dev/zero of={uki} bs=1 count=256 seek=8192 conv=notrunc"
)
target.succeed("sync")
serial = target.reboot_expect_rejected(settle=120)
# reboot_expect_rejected raises if the tampered image booted; if we
# got here the firmware refused it. Surface the serial tail.
print("=== post-tamper serial tail ===\n" + serial[-2000:])
