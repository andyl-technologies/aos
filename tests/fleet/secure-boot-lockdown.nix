# tests/fleet/secure-boot-lockdown.nix — Kernel lockdown under Secure Boot.
#
# Firmware Secure Boot stops unsigned boot binaries from loading;
# lockdown stops the running (signed) kernel from being turned into an
# unsigned-code loader. This boots the lockdown deployment kernel
# under enforcing SB and proves lockdown is active and enforcing:
#
#   1. Boot (Setup Mode) → enroll db/KEK/PK → reboot into enforcing SB
#      (same path as the secure-boot test; the image is signed).
#   2. The cmdline carries `lockdown=confidentiality`, and
#      /sys/kernel/security/lockdown reports it active.
#   3. A lockdown-forbidden operation (reading /dev/mem) is blocked —
#      direct proof the LSM is enforcing, not merely compiled in.
#   4. Best-effort: an unsigned/tampered module is rejected (the kernel
#      verifies the appended signature before symbol resolution).
#
# Uses the lockdown deployment kernel, so this is a heavy CI run (a full
# kernel rebuild) — kept separate from the firmware secure-boot test.
{
  lib,
  pkgs,
  systems,
}: {
  name = "secure-boot-lockdown";
  timeout = 1800;

  machines = {
    # The base image ships only ESP and root-a;
    # systemd-repart creates swap/var on first boot. /var is required to reach
    # multi-user (see tests/fleet/secure-boot.nix).
    target = {
      system = systems.server-secureboot-lockdown;
      extraModules = [../../systems/_server-test-packages.nix];
      bootMode = "image";
      imageDiskMiB = 16384;
      packages = ["aos-test-agent"];
    };
  };

  testScript =
    ''
      UTIL_LINUX = ${builtins.toJSON "${pkgs.util-linux}"}
      EFITOOLS = ${builtins.toJSON "${pkgs.efitools}"}
      SECURE_BOOT_TEST_KEYS = ${builtins.toJSON "${pkgs.secure-boot-test-keys}"}
    ''
    + builtins.readFile ./_secure_boot_common.py
    + "\n"
    + builtins.readFile ./_secure-boot-lockdown.py;
}
