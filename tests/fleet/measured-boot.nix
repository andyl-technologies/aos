# tests/fleet/measured-boot.nix — measured/verified boot + TPM-sealed /var.
#
# Proves the boot is measured into a (virtual) TPM and
# that /var is LUKS2-encrypted with its key sealed to a *signed PCR
# policy*, so it unlocks unattended across reboots:
#
#   1. First boot is in Setup Mode (no keys enrolled). PCR 7 (Secure Boot
#      state) is not yet the enforcing value, so /var is brought up plain
#      so the system reaches multi-user. Assert the vTPM is present.
#   2. Enroll db → KEK → PK via efivarfs, then reboot into enforcing SB.
#   3. On the first enforcing boot aos-var-crypt LUKS2-formats /var and
#      seals its key to the legacy signed-PCR-11 + pinned-PCR-7 policy, plus a
#      recovery key. Use that key to migrate in place to pinned PCRs 7+12,
#      verify the new token before deleting the old token, and retain durable
#      migration evidence.
#   4. Prove the running root is the dm-verity mapper selected by the UKI,
#      its live root hash and backing devices match the measured `.cmdline`,
#      and the achieved PCR 11 is one predicted from those exact UKI sections.
#      Also prove the base library and evaluator are present in the verified
#      immutable lower store, then alter a copy of the root data and require
#      `veritysetup verify` to reject it.
#   5. Reboot again and assert /var unlocks UNATTENDED via the TPM2 token
#      (no passphrase) — the new boot re-measured PCR 11 but the signed
#      policy still unseals, and pinned PCRs 7 and 12 are unchanged.
#
# Single image-boot machine with a vTPM (server-verity: server + dm-verity +
# SB-signed + PCR-policy-signed image + the bundled test-agent payload).
{
  lib,
  pkgs,
  systems,
}: let
  measuredSystem = systems.server-verity.extendModules {
    modules = [
      {
        # Exercise the deployed-host transition rather than only fresh
        # enrollment under the new default.
        aos.boot.secureBoot.measuredBoot.pinnedPcrs = lib.mkForce "7";
        # Boundary tests temporarily duplicate a complete normal UKI so a
        # failed addon boot cannot affect the clean default entry.
        aos.image.extraFirmwareFreeMiB = 192;
        # Keep the serial console last so /dev/console and journald expose
        # initrd transaction failures in the fleet-test transcript.
        aos.boot.kernelParams = lib.mkAfter ["console=ttyS0,115200"];
        imports = [../../systems/_server-test-packages.nix];
        aos.packages.test-http-server = {
          package = pkgs.test-http-server;
          bundle = true;
        };
        environment.systemPackages = [pkgs.binutils pkgs.diffutils pkgs.jq];
        # These are deliberate guest-side verification fixtures: objcopy
        # independently reads the booted UKI, while test-http-server proves
        # package activation across measured configuration generations.
        aos.image.testArtifactRoots = [pkgs.binutils pkgs.test-http-server];
        aos.image.budgets.maxRootMiB = 768;
        # Retain both recovery UKIs, a complete inactive update transaction,
        # and the boundary test's extra normal-UKI staging space.
        aos.image.budgets.maxFirmwarePartitionMiB = 704;
        # Guest-side UKI inspection and policy verification retain binutils,
        # jq, and diffutils in this fixture's measured runtime closure.
        aos.image.budgets.maxRuntimeClosureMiB = 3072;
        aos.image.budgets.maxDownloadMiB = 816;
      }
    ];
  };
  measuredVarNodes = builtins.filter (
    node: builtins.elem "measured-var.aos-var-crypt" node.identity
  ) (builtins.attrValues measuredSystem.config.system.build.initrdDeploymentBundle.nativeTransaction.graph.nodes);
  measuredVarDependencies = (builtins.head measuredVarNodes).input.dependencies;
  verityReadiness = "aos-verity-root-verify.service";
  ukiBMedia = effectiveSystem: let
    measuredImage = effectiveSystem.config.system.build.image.raw;
    dbKey = effectiveSystem.config.aos.boot.secureBoot.dbKey;
    dbCert = effectiveSystem.config.aos.boot.secureBoot.dbCert;
  in
    pkgs.mkDerivation {
      pname = "aos-measured-boot-uki-b-media";
      version = "1";
      src = null;
      buildDeps = [
        pkgs.coreutils
        pkgs.e2fsprogs
        pkgs.sbsigntools
        pkgs.systemd.tools
      ];
      runtimeDeps = [];
      propagatedDeps = [];
      phases = [
        {
          name = "install";
          script = ''
            mkdir -p media $out
            cp ${measuredImage}/uki-b.efi media/uki-b.efi
            ${pkgs.systemd.tools}/bin/ukify build \
              --stub=${pkgs.systemd}/lib/systemd/boot/efi/addonx64.efi.stub \
              --cmdline='rdinit=/bin/sh' \
              --output=media/unsigned.addon.efi
            ${pkgs.sbsigntools}/bin/sbsign \
              --key ${dbKey} \
              --cert ${dbCert} \
              --output media/signed.addon.efi \
              media/unsigned.addon.efi
            payload_bytes=$(${pkgs.coreutils}/bin/du -sb media | ${pkgs.coreutils}/bin/cut -f1)
            media_bytes=$(( (payload_bytes + 64 * 1024 * 1024 + 1048575) / 1048576 * 1048576 ))
            ${pkgs.coreutils}/bin/truncate -s "$media_bytes" uki-b-media.img
            ${pkgs.e2fsprogs}/sbin/mkfs.ext4 -q -L aos-uki-b -d media uki-b-media.img
            mv uki-b-media.img $out/uki-b-media.img
          '';
        }
      ];
    };
  # Blank GPT fixtures for the sealed data mirror's two members. The
  # provisioning transaction seeds repart from each target's GPT UUID, so the
  # disks carry a primary table with distinct GUIDs before first boot.
  mkEmptyDiskGpt = name: diskGuid:
    pkgs.runCommand "aos-measured-boot-empty-${name}-gpt" {
      buildDeps = [pkgs.gptfdisk];
    } ''
        work_disk="$TMPDIR/empty-disk.img"
        truncate -s 1024M "$work_disk"
        ${pkgs.gptfdisk}/sbin/sgdisk --clear \
          --disk-guid=${diskGuid} \
          "$work_disk"
      dd if="$work_disk" of="$out/disk.gpt" bs=512 count=34 status=none
    '';
  sealedMemberAGpt = mkEmptyDiskGpt "sealed-a" "22222222-3333-4444-8555-666666666661";
  sealedMemberBGpt = mkEmptyDiskGpt "sealed-b" "22222222-3333-4444-8555-666666666662";
  recoveryMedia = effectiveSystem: let
    recoveryBundle = effectiveSystem.config.system.build.recoveryBundle;
  in
    pkgs.mkDerivation {
      pname = "aos-measured-boot-recovery-media";
      version = "1";
      src = null;
      buildDeps = [pkgs.coreutils pkgs.e2fsprogs];
      runtimeDeps = [];
      propagatedDeps = [];
      phases = [
        {
          name = "install";
          script = ''
            mkdir -p media/aos/recovery $out
            cp -a ${recoveryBundle}/aos/recovery/. media/aos/recovery/
            bundle_bytes=$(${pkgs.coreutils}/bin/du -sb ${recoveryBundle}/aos/recovery | ${pkgs.coreutils}/bin/cut -f1)
            media_bytes=$(( (bundle_bytes + 256 * 1024 * 1024 + 1048575) / 1048576 * 1048576 ))
            ${pkgs.coreutils}/bin/truncate -s "$media_bytes" recovery-media.img
            ${pkgs.e2fsprogs}/sbin/mkfs.ext4 -q -L AOS-RECOVERY \
              -d media recovery-media.img
            mv recovery-media.img $out/recovery-media.img
          '';
        }
      ];
    };
in {
  name = assert builtins.elem verityReadiness measuredVarDependencies.requires; "measured-boot";
  # Image boot + enrollment/migration + the A/B counted-candidate lifecycle.
  timeout = 5400;
  # The emulated TPM (swtpm) adds tens of seconds of slow command
  # round-trips to every boot (firmware measurement, kernel TCG init,
  # systemd PCR phases, the cryptenroll/cryptsetup TPM2 ops), so each
  # boot needs well above the 180s default.
  bootTimeout = 600;

  machines = {
    # systemd-repart carves swap and var. /var is left raw (repart
    # omits Format= under measured boot) — aos-var-crypt owns its filesystem:
    # plain ext4 on the Setup boot, LUKS2 once enforcing.
    target = {
      system = measuredSystem;
      bootMode = "image";
      imageDiskMiB = 16384;
      tpm = true;
      extraDisks = [
        {
          interface = "scsi";
          # The source filesystem sizes itself from the UKI. This declared
          # capacity leaves bounded growth room and the driver rejects any
          # future artifact that exceeds it before launching QEMU.
          sizeMiB = 256;
          serial = "uki-b-media";
          source = effectiveSystem: "${ukiBMedia effectiveSystem}/uki-b-media.img";
          readOnly = true;
        }
        {
          interface = "usb";
          # QEMU's usb-storage device defaults to fixed media. Model an
          # operator-provided removable drive so recovery's sysfs topology
          # check exercises the production transport boundary.
          removable = true;
          sizeMiB = 8192;
          serial = "aos-recovery-media";
          source = effectiveSystem: "${recoveryMedia effectiveSystem}/recovery-media.img";
          # The recovery environment always mounts this untrusted transport
          # read-only. Keeping the harness copy writable lets the normal test
          # boot corrupt its manifest and prove signature rejection.
          readOnly = false;
        }
        # Two members of a TPM-sealed data mirror declared from host.nix. The
        # array is created in the first-boot transaction, stays raw through
        # Setup Mode, and is LUKS2-sealed by the same enforcing boot that
        # seals /var.
        {
          serial = "aos-sealed-a";
          sizeMiB = 1024;
          source = "${sealedMemberAGpt}/disk.gpt";
        }
        {
          serial = "aos-sealed-b";
          sizeMiB = 1024;
          source = "${sealedMemberBGpt}/disk.gpt";
        }
      ];
      # The bundled guest agent retains its native service declaration in
      # every replayed configuration, preserving the test command channel.
      metadata."host.nix" = ''
        { ... }: {
          "aos-test-agent".enable = true;
          aos.provisioning.storage = {
            partitions = {
              sealed-a = {
                device = "/dev/disk/by-id/virtio-aos-sealed-a";
                sizeMin = "512M";
                sizeMax = "512M";
              };
              sealed-b = {
                device = "/dev/disk/by-id/virtio-aos-sealed-b";
                sizeMin = "512M";
                sizeMax = "512M";
              };
            };
            arrays.sealed = {
              level = "raid1";
              members = [ "sealed-a" "sealed-b" ];
              encryption = "tpm2";
            };
          };
          aos.filesystems.volumes.sealed.mountPoint = "/srv/sealed";

          # Persistent homes on their own TPM-sealed root-disk partition: the
          # volume mounts at aos.homes.directory and the /home bind follows it.
          aos.provisioning.storage.partitions.home = {
            sizeMin = "512M";
            sizeMax = "512M";
            encryption = "tpm2";
          };
          aos.filesystems.volumes.home.mountPoint = "/var/home";
          aos.homes.enable = true;
          aos.users.groups.alice = { gid = 1000; members = []; };
          aos.users.users.alice = {
            uid = 1000;
            group = "alice";
            shell = "${pkgs.bash}/bin/bash";
            description = "Sealed-home user";
          };
        }
      '';
      # binutils extracts the measured UKI sections; jq validates the signed
      # policy and the native evaluation descriptor. Both are AOS-built packages and are
      # themselves inside the verified root exercised below.
      packages = ["test-http-server"];
    };
  };

  testScript =
    # python
    ''
      CS = "${pkgs.cryptsetup}/sbin/cryptsetup"
      VS = "${pkgs.cryptsetup}/sbin/veritysetup"
      OBJCOPY = "${pkgs.binutils}/bin/objcopy"
      JQ = "${pkgs.jq}/bin/jq"
      CMP = "${pkgs.diffutils}/bin/cmp"
      MEASURE = "${pkgs.systemd}/lib/systemd/systemd-measure"
      APM = "${pkgs.aos.apm}/bin/apm"
      PACKAGE_RUNTIME = "${pkgs.aos.packageRuntime}/bin/aos-package-runtime"
      TPM2_CHECKQUOTE = "${pkgs.tpm2-tools}/bin/tpm2_checkquote"
      TPM2_PCREXTEND = "${pkgs.tpm2-tools}/bin/tpm2_pcrextend"
      TPM2_PCRREAD = "${pkgs.tpm2-tools}/bin/tpm2_pcrread"
      VAR_POLICY_MIGRATE = "${pkgs.aos-systemd-var-policy}/bin/aos-var-policy-migrate"
      MOUNT = "${pkgs.util-linux}/bin/mount"
      UMOUNT = "${pkgs.util-linux}/bin/umount"
      BOOTCTL = "${pkgs.systemd}/bin/bootctl"
      COREUTILS = "${pkgs.coreutils}"
      UTIL_LINUX = "${pkgs.util-linux}"
      EFITOOLS = "${pkgs.efitools}"
      SECURE_BOOT_TEST_KEYS = "${pkgs.secure-boot-test-keys}"
      SYSTEMD = "${pkgs.systemd}"
      MEASURED_BOOT_LIB = ${builtins.toJSON "${./_measured_boot_lib.py}"}
      MEASURED_BOOT_DIR = ${builtins.toJSON "${./_measured_boot}"}
    ''
    + builtins.readFile ./_measured-boot.py;
}
