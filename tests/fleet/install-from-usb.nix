# tests/fleet/install-from-usb.nix - Unattended bare-metal installation from USB.
#
# Each machine starts with a blank virtio disk and a removable USB stick
# holding installer media built from its own system:
#
#   target:  host.nix on the stick's AOS-META partition opts into unattended
#            installation onto /dev/disk/by-id/virtio-aos-install-target.
#            OVMF falls through the blank disk to the stick, the installer
#            initrd authorizes and evaluates host.nix, verifies the db-signed
#            payload, writes the release image, sets BootNext, and reboots.
#            The installed system's first boot then reads the same host.nix
#            from the still-attached stick and provisions storage.
#   refused: host.nix omits the opt-in. The installer must stop with a
#            console diagnostic before touching the disk, and never reboot.
#
# Both machines carry a vTPM: the measured-boot image needs one, and it makes
# QEMU reset in place on the installer's reboot instead of exiting.
{
  lib,
  mkSystem,
  pkgs,
}: let
  targetDevice = "/dev/disk/by-id/virtio-aos-install-target";

  system = mkSystem [
    ../../systems/server-verity.nix
    ../../systems/_server-test-packages.nix
    {
      aos.image.budgets.maxRootMiB = 640;
    }
  ];
in {
  name = "install-from-usb";
  # The installer decompresses, writes, and reads back the full image before
  # the installed system's first boot partitions and formats storage.
  timeout = 3000;
  bootTimeout = 1500;
  systemReadyTimeout = 300;

  machines = {
    target = {
      inherit system;
      bootMode = "installer";
      imageDiskMiB = 16384;
      packages = ["aos-test-agent"];
      memoryMiB = 4096;
      tpm = true;
      metadata."host.nix" = ''
        {
          aos.provisioning.install = {
            mode = "unattended";
            targetDevice = "${targetDevice}";
          };
          aos.provisioning.storage.partitions.var.sizeMin = "6G";
        }
      '';
    };

    refused = {
      inherit system;
      bootMode = "installer";
      imageDiskMiB = 16384;
      memoryMiB = 4096;
      tpm = true;
      expectAgent = false;
      metadata."host.nix" = ''
        {
          aos.provisioning.storage.partitions.var.sizeMin = "6G";
        }
      '';
    };
  };

  testScript =
    # python
    ''
      TARGET_DEVICE = ${builtins.toJSON targetDevice}
    ''
    + builtins.readFile ./_install-from-usb.py;
}
