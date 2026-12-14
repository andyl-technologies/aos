# tests/fleet/secure-boot.nix — Secure Boot enforcement, end to end.
#
# Proves the firmware actually ENFORCES Secure Boot
# against our own keys, using the real Setup-Mode → User-Mode enrollment
# path (no offline vars injection):
#
#   1. Boot the SB-signed image under the (SB-enabled) OVMF. No keys are
#      enrolled yet, so the firmware is in Setup Mode and boots the image
#      regardless of signature. Assert SetupMode=1, SecureBoot=0.
#   2. Enroll db → KEK → PK via efivarfs (`aos-sb-enroll`). Setting PK
#      exits Setup Mode. Assert SetupMode=0.
#   3. Reboot. The firmware now ENFORCES: it must load the db-signed UKI
#      and sd-boot. Assert the machine comes back, SecureBoot=1,
#      SetupMode=0, and bootctl reports "Secure Boot: enabled (user)".
#   4. NEGATIVE (load-bearing): tamper the UKI on the ESP and reboot. The
#      enforcing firmware must REFUSE it — the agent never returns and the
#      serial shows a firmware rejection.
#
# Single image-boot machine (server-secureboot: server + signed image +
# the bundled aos-test-agent package). This is the first CI proof that the
# sd-boot/UKI chain is signed AND that the firmware rejects tampering.
{
  pkgs,
  systems,
}: {
  name = "secure-boot";
  # Image boot + enroll + reboot-to-enforcing + a second (rejected)
  # reboot. Budgeted like the other image-boot tests plus two reboots.
  timeout = 1800;

  machines = {
    # The base image ships only ESP and root-a;
    # systemd-repart creates swap/var on first boot. /var is required for the
    # system to reach multi-user (identity + role activation persist there).
    target = {
      system = systems.server-secureboot;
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
      MOUNT = ${builtins.toJSON "${pkgs.util-linux}/bin/mount"}
    ''
    + builtins.readFile ./_secure_boot_common.py
    + "\n"
    + builtins.readFile ./_secure-boot.py;
}
