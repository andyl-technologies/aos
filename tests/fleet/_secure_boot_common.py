# Shared Secure Boot helpers for tests/fleet/secure-boot*.nix.
# Embedded via builtins.readFile before each test script after store path exports.

SB_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"


def efivar_byte(machine, name):
    """Read the single-byte value of an EFI Secure Boot variable."""
    # efivarfs entries are 4 attribute bytes followed by the data;
    # for SecureBoot/SetupMode the data is a single 0/1 byte.
    path = f"/sys/firmware/efi/efivars/{name}-{SB_GUID}"
    out = machine.succeed(f"od -An -tu1 -j4 -N1 {path}").strip()
    return int(out)


def enroll_and_reboot_enforcing(machine, util_linux, efitools, keys_dir):
    """Verify Setup Mode, enroll db/KEK/PK, reboot, and assert enforcing Secure Boot."""
    # 1. First boot — SB-enabled OVMF in Setup Mode.
    machine.succeed("systemctl is-active multi-user.target")
    machine.succeed("test -d /sys/firmware/efi/efivars")
    # efivarfs is built into the kernel (CONFIG_EFIVAR_FS=y), so systemd
    # mounts it early and the SB variables are visible.
    assert efivar_byte(machine, "SetupMode") == 1, "expected Setup Mode before enrollment"
    assert efivar_byte(machine, "SecureBoot") == 0, "SB should not be enforcing yet"

    # 2. Enroll db -> KEK -> PK (guest-side, via efivarfs).
    # The aos-sb-enroll wrapper isn't on the test agent's restricted PATH,
    # so drive efi-updatevar directly by store path with util-linux on PATH
    # (efi-updatevar shells out to `mount -l`). db and KEK first (Setup Mode),
    # then PK (setting PK exits Setup Mode -> enforcing).
    eu = f"PATH={util_linux}/bin:$PATH {efitools}/bin/efi-updatevar"
    for var in ("db", "KEK", "PK"):
        machine.succeed(f"{eu} -f {keys_dir}/{var}.auth {var} 2>&1")
    assert efivar_byte(machine, "SetupMode") == 0, "PK enrollment should exit Setup Mode"

    # 3. Reboot into enforcing mode; the signed UKI must load.
    machine.reboot()
    machine.wait_until_succeeds("systemctl is-active multi-user.target", timeout=120)
    assert efivar_byte(machine, "SecureBoot") == 1, "Secure Boot should be enforcing"
    assert efivar_byte(machine, "SetupMode") == 0, "should remain in User Mode"
