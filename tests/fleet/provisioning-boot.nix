# tests/fleet/provisioning-boot.nix — provisioning smoke test.
#
# The minimal end-to-end proof of the boot substrate. It exercises
# metadata transport, repartitioning, config evaluation, and activation in one boot.
#
#   * the initrd authenticating literal platform-provided host.nix,
#   * complete initrd evaluation projecting its typed swap + var plan,
#   * systemd-repart carving that plan in the
#     trailing free space of the grown per-run image disk,
#   * `aos-config-seed` scaffolding the empty per-gen /etc lower,
#   * per-VM identity (hostname, /etc/hosts, the eth0 .network, the guest-agent
#     unit) baked into the image /etc via `extendModules`,
#
# and asserts the machine reaches multi-user.target with the identity applied,
# the read-only erofs root mounted, and /var carved by repart. It is the cheap
# gate that must pass before the heavier image-boot install tests
# (install-from-image / secure-boot / measured-boot).
{
  lib,
  mkSystem,
  pkgs,
  systems,
}: let
  # The provisioning transaction derives its deterministic repart seed from
  # each target's GPT UUID. Keep only the primary GPT in the store fixture;
  # the driver expands it to the declared disk size and systemd-repart writes
  # the canonical backup table while applying the first partition plan. Each
  # extra disk gets its own GUID so no two targets share a repart seed.
  mkEmptyDiskGpt = name: diskGuid:
    pkgs.runCommand "aos-provisioning-empty-${name}-gpt" {
      buildDeps = [pkgs.gptfdisk];
    } ''
        work_disk="$TMPDIR/empty-disk.img"
        truncate -s 4096M "$work_disk"
        ${pkgs.gptfdisk}/sbin/sgdisk --clear \
          --disk-guid=${diskGuid} \
          "$work_disk"
      dd if="$work_disk" of="$out/disk.gpt" bs=512 count=34 status=none
    '';
  emptyDataDiskGpt = mkEmptyDiskGpt "data-disk" "11111111-2222-4333-8444-555555555556";
  emptyMirrorDiskGpt = mkEmptyDiskGpt "mirror-disk" "11111111-2222-4333-8444-555555555557";
  emptyMirrorDisk2Gpt = mkEmptyDiskGpt "mirror-disk-2" "11111111-2222-4333-8444-555555555558";
in {
  name = "provisioning-boot";
  # Shared image builds plus positive, fallback, multi-device, mirrored, and
  # fail-closed UEFI boots. No registry or upgrade, so this remains cheaper
  # than install-from-image.
  timeout = 1800;

  machines = {
    node = {
      system = systems.server-test;
      bootMode = "image";
      imageDiskMiB = 16384;
      packages = ["aos-test-agent"];
      metadata."host.nix" = ''
        {
          aos.provisioning.storage.partitions = {
            swap = {
              sizeMin = "1G";
              sizeMax = "1G";
            };
            var.sizeMin = "2G";
          };
        }
      '';
    };
    fallback = {
      system = systems.server-test;
      bootMode = "image";
      imageDiskMiB = 16384;
      packages = ["aos-test-agent"];
    };
    multidisk = {
      system = systems.server-test;
      bootMode = "image";
      imageDiskMiB = 16384;
      packages = ["aos-test-agent"];
      extraDisks = [
        {
          serial = "aos-data";
          sizeMiB = 4096;
          source = "${emptyDataDiskGpt}/disk.gpt";
        }
      ];
      metadata."host.nix" = ''
        {
          aos.provisioning.storage.partitions.data = {
            device = "/dev/disk/by-id/virtio-aos-data";
            label = "data";
            sizeMin = "1G";
            sizeMax = "1G";
            format = "ext4";
          };
        }
      '';
    };
    # The system-state volume and a data volume each live on a two-member
    # MD mirror declared entirely from host.nix. The root disk contributes
    # the fixed `var` member; the second member and both data members sit on
    # two extra virtio disks. The data mirror is xfs, so the initrd formats
    # a non-default filesystem and stage 2 mounts it by label.
    mirrored = {
      system = systems.server-test;
      bootMode = "image";
      imageDiskMiB = 16384;
      packages = ["aos-test-agent"];
      extraDisks = [
        {
          serial = "aos-mirror";
          sizeMiB = 4096;
          source = "${emptyMirrorDiskGpt}/disk.gpt";
        }
        {
          serial = "aos-mirror-2";
          sizeMiB = 4096;
          source = "${emptyMirrorDisk2Gpt}/disk.gpt";
        }
      ];
      metadata."host.nix" = ''
        {
          aos.provisioning.storage = {
            partitions = {
              var = {
                sizeMin = "2G";
                sizeMax = "2G";
                grow = false;
              };
              var-mirror = {
                device = "/dev/disk/by-id/virtio-aos-mirror";
                sizeMin = "2G";
                sizeMax = "2G";
                priority = 9000;
              };
              data-a = {
                device = "/dev/disk/by-id/virtio-aos-mirror";
                sizeMin = "1G";
                sizeMax = "1G";
                priority = 1000;
              };
              data-b = {
                device = "/dev/disk/by-id/virtio-aos-mirror-2";
                sizeMin = "1G";
                sizeMax = "1G";
              };
            };
            arrays = {
              var = {
                level = "raid1";
                members = [ "var" "var-mirror" ];
              };
              data = {
                level = "raid1";
                members = [ "data-a" "data-b" ];
                format = "xfs";
              };
            };
          };
          aos.filesystems.volumes.data.mountPoint = "/srv/data";
        }
      '';
    };
    invalid = {
      system = systems.server-test;
      bootMode = "image";
      imageDiskMiB = 16384;
      packages = ["aos-test-agent"];
      expectAgent = false;
      # A legacy-style JSON provisioning bundle is merely invalid host.nix;
      # there is no parallel JSON configuration path or fallback on failure.
      metadata."host.nix" = ''{"storage":{"partitions":{}}}'';
    };
    signed_invalid = {
      system = systems.server-test;
      bootMode = "image";
      imageDiskMiB = 16384;
      packages = ["aos-test-agent"];
      expectAgent = false;
      extraModules = [
        {
          aos.apm.configKeys.ops = [
            "ops:Ed25519:AAAAC3NzaC1lZDI1NTE5AAAAIJiuCf/fX/rsn5ODyT5ebEVtabAmZceKi2aD+cBWjWKL"
          ];
          aos.config.evalAtBoot.trust = "signed";
        }
      ];
      metadata."host.nix" = ''
        { aos.provisioning.storage.partitions.var.sizeMin = "2G"; }
      '';
    };
  };

  testScript =
    # python
    ''
      JQ = ${builtins.toJSON "${pkgs.jq}/bin/jq"}
      LSBLK = ${builtins.toJSON "${pkgs.util-linux}/bin/lsblk"}
      MDADM = ${builtins.toJSON "${pkgs.mdadm}/sbin/mdadm"}
      SFDISK = ${builtins.toJSON "${pkgs.util-linux}/sbin/sfdisk"}
      SYSTEMD_REPART = ${builtins.toJSON "${pkgs.systemd}/bin/systemd-repart"}
    ''
    + builtins.readFile ./_provisioning_boot/_common.py
    + "\n"
    + builtins.readFile ./_provisioning_boot/_layouts.py
    + "\n"
    + builtins.readFile ./_provisioning_boot/_rejection.py;
}
