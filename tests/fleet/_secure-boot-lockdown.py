# Test script extracted from tests/fleet/secure-boot-lockdown.nix.
# Embedded via builtins.readFile after _secure_boot_common.py and store path exports.

# 1. Setup Mode -> enroll -> reboot into enforcing SB.
enroll_and_reboot_enforcing(target, UTIL_LINUX, EFITOOLS, SECURE_BOOT_TEST_KEYS)

# 2. Lockdown engaged in confidentiality mode.
cmdline = target.succeed("cat /proc/cmdline")
assert "lockdown=confidentiality" in cmdline, (
    f"lockdown= missing from cmdline: {cmdline}"
)
lockdown = target.succeed("cat /sys/kernel/security/lockdown")
print("=== /sys/kernel/security/lockdown ===\n" + lockdown)
assert "[confidentiality]" in lockdown, (
    f"lockdown LSM not in confidentiality mode: {lockdown}"
)

# 3. A lockdown-forbidden op is blocked (enforcement).
# Under confidentiality lockdown, reading kernel memory via /dev/mem
# is denied — EPERM — even as root. This is direct proof the LSM is
# enforcing rather than merely present.
target.fail("dd if=/dev/mem of=/dev/null bs=1 count=1 2>/dev/null")

# 4. Best-effort: unsigned module rejected.
# MODULE_SIG_FORCE + module.sig_enforce: a module whose appended
# signature no longer verifies must be refused (the sig is checked
# before symbol resolution, so this holds even for a module with
# unmet deps). Skipped if modules are compressed (insmod can't load
# a raw .ko then) — the lockdown + /dev/mem proofs above stand.
ko = target.succeed(
    "find /lib/modules -name '*.ko' 2>/dev/null | head -1 || true"
).strip()
if ko:
    sz = int(target.succeed(f"stat -c %s {ko}").strip())
    target.succeed(f"cp {ko} /tmp/bad.ko")
    # Zero a stretch inside the appended PKCS#7 signature region.
    target.succeed(
        f"dd if=/dev/zero of=/tmp/bad.ko bs=1 count=64 "
        f"seek={sz - 200} conv=notrunc 2>/dev/null"
    )
    out = target.fail("insmod /tmp/bad.ko 2>&1") or ""
    dmesg = target.succeed("dmesg | tail -40")
    blob = out + "\n" + dmesg
    assert any(
        m in blob
        for m in (
            "Key was rejected",
            "signature",
            "unsigned module",
            "module verification failed",
            "Loading of unsigned",
        )
    ), f"insmod failed but not for a signature reason:\n{blob}"
    print("unsigned-module rejection confirmed")
else:
    print("modules are compressed — skipping insmod check (lockdown proven above)")
