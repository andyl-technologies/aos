##! Package-owned systemd boot disk image builder (sandbox-compatible).
##!
##! Produces a GPT disk image from a generic root filesystem and the closed
##! artifact record supplied by the selected boot-platform implementation.
##!
##! systemd-repart creates swap and /var partitions on first boot
##! in the unallocated space after root-a.
##!
##! Build strategy (no losetup/mount — fully sandbox-compatible):
##!   1. The selected provider builds root.img (erofs or ext4, root-owned)
##!   2. Copy the selected boot platform's firmware-facing tree
##!   4. mkfs.vfat + mcopy → creates FAT32 ESP image
##!   5. sfdisk + dd → assembles partitions into final GPT image
##!
##! Arguments:
##!   pkgs   — AOS package set
##!   buildPackages — build-platform tools for unsigned assembly
##!   lib    — AOS library
##!   system — evaluated system configuration (from evalModules)
##!   name   — image name slug
##!
##! Output: zstd-compressed disk bytes + portable public image-info.json
{
  pkgs,
  buildPackages,
  lib,
  system,
  name,
  kernel,
  systemVariant,
  runtimeClosureAudit,
  bootArtifacts,
  rawDiskFilename,
  rawMetadataFilename,
  rawDeliveryFilename ? "image-delivery.json",
  rootfs,
  targetPlatform,
}: let
  kernelParams = bootArtifacts.kernelParams;
  kernelParamsB = bootArtifacts.kernelParamsB;

  version = system.config.aos.system.version;

  budgets = system.config.aos.image.budgets;
  deliveryCompressionLevel = system.config.aos.image.deliveryCompressionLevel;
  deliveryCompressionArgs =
    lib.optionalString (deliveryCompressionLevel >= 20) "--ultra "
    + "-${toString deliveryCompressionLevel} --long=27 -T1 --no-progress";
  espStartSector = 2048; # 1 MiB GPT + alignment

  # UEFI ESP partition GUID.
  espGuid = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
  guidFrom = seed: let
    digest = builtins.hashString "sha256" seed;
  in "${builtins.substring 0 8 digest}-${builtins.substring 8 4 digest}-${builtins.substring 12 4 digest}-${builtins.substring 16 4 digest}-${builtins.substring 20 12 digest}";
  identitySeed = "aos-image:${version}:${targetPlatform.system}:${name}";
  rootfsPname = "aos-image-${name}-rootfs";
  verityDigest = builtins.hashString "sha256" "aos-rootfs:verity:${rootfsPname}:aos-root";
  verityUuid = "${builtins.substring 0 8 verityDigest}-${builtins.substring 8 4 verityDigest}-4${builtins.substring 13 3 verityDigest}-8${builtins.substring 17 3 verityDigest}-${builtins.substring 20 12 verityDigest}";
  veritySalt = builtins.substring 0 64 (builtins.hashString "sha256" "aos-rootfs:salt:${rootfsPname}:aos-root");
  diskGuid = guidFrom "${identitySeed}:disk";
  espPartitionGuid = guidFrom "${identitySeed}:esp";
  rootAPartitionGuid = guidFrom "${identitySeed}:root-a";
  rootAHashPartitionGuid = guidFrom "${identitySeed}:root-a-hash";
  rootBPartitionGuid = guidFrom "${identitySeed}:root-b";
  rootBHashPartitionGuid = guidFrom "${identitySeed}:root-b-hash";
  fatVolumeId = lib.toUpper (builtins.substring 0 8 (builtins.hashString "sha256" "${identitySeed}:fat"));
  # Architecture-specific Discoverable Partitions Specification types keep
  # immutable root slots in a separate matching domain from operator-created
  # linux-generic data partitions. Discovery remains disabled; AOS still
  # selects slots explicitly by partlabel.
  dpsTypes = {
    x86_64 = {
      root = "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709";
      verity = "2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5";
    };
    aarch64 = {
      root = "B921B045-1DF0-41C3-AF44-4C6F280D3FAE";
      verity = "DF3300CE-D69F-4C92-978C-9BFB0F38D820";
    };
    i686 = {
      root = "44479540-F297-41B2-9AF7-D131D5F0458A";
      verity = "D13C5D3B-B5D1-422A-B29F-9454FDC89D76";
    };
    riscv64 = {
      root = "72EC70A6-CF74-40E6-BD49-4BDA08E8F224";
      verity = "B6ED5582-440B-4209-B8DA-5FF7C419EA3D";
    };
  };
  dpsType =
    dpsTypes.${targetPlatform.constraints.cpu}
    or (throw "no DPS root partition types for ${targetPlatform.system}");
  rootGuid = dpsType.root;
  verityGuid = dpsType.verity;
  rootFsType = system.config.aos.filesystems.rootFsType;
  sb = system.config.aos.boot.secureBoot;
  externalFinalization = sb.externalFinalization.enable;
  localSecureBootSigning = bootArtifacts.localSecureBootSigning;
  dbCertificate = bootArtifacts.dbCertificate;
  moduleCertificate = sb.lockdown._effectiveModuleSigningCert;
  pcrPublicKey = bootArtifacts.pcrPublicKey;
  enrollmentDirectory = sb._effectiveEnrollAuthDir;
  verityEnabled = system.config.aos.security.verity.enable;
  recovery = system.config.aos.boot.recovery;
  recoveryEnabled = bootArtifacts.recoveryEnabled;
  inherit
    (bootArtifacts)
    espTree
    espUkiFilename
    recoveryCmdline
    recoveryInitrdA
    recoveryInitrdB
    recoverySlotManifest
    recoveryUkiA
    recoveryUkiB
    ukiA
    ukiB
    ukiAStoreFilename
    ukiBStoreFilename
    ukiOsRelease
    ;
  uki = ukiA;

  assemblyRecipeTemplate = {
    schema_version = "aos.image.assembly-recipe/v3";
    release = version;
    platform = targetPlatform.system;
    system_variant = systemVariant;
    kernel_release = kernel.configuration.release;
    recovery_abi = recovery.abi;
    sbat_generation = lib.toInt system.config.aos.system.stateVersion;
    sbat = {
      component = "aos";
      vendor = "Andyl Inc.";
      package = "aos";
      url = "https://aos.dev";
    };
    command_lines = {
      slot_a = "";
      slot_b = "";
      recovery = recoveryCmdline;
    };
    signer_roles = {
      secure_boot = sb.externalFinalization.secureBootRole;
      module = sb.externalFinalization.moduleRole;
      pcr = sb.externalFinalization.pcrRole;
    };
    layout = {
      sector_size = 512;
      alignment_sectors = 2048;
      esp_start_sector = espStartSector;
      esp_size_mib = budgets.maxFirmwarePartitionMiB;
      root_partition_mib = system.config.aos.image.rootPartitionMiB;
      verity_partition_mib = budgets.maxVerityMiB;
      root_filesystem_type = rootFsType;
      root_filesystem_uuid = "bdfb6fc9-0000-4000-8000-000000000001";
      root_filesystem_label = "aos-root";
      erofs_compression_level = system.config.aos.image.erofsCompressionLevel;
      verity_uuid = verityUuid;
      verity_salt = veritySalt;
      esp_extra_free_mib = system.config.aos.image.extraFirmwareFreeMiB;
      disk_guid = diskGuid;
      partition_type_guids = {
        esp = espGuid;
        root = rootGuid;
        verity = verityGuid;
      };
      partition_guids = {
        esp = espPartitionGuid;
        root_a = rootAPartitionGuid;
        root_a_hash = rootAHashPartitionGuid;
        root_b = rootBPartitionGuid;
        root_b_hash = rootBHashPartitionGuid;
      };
      fat_volume_id = fatVolumeId;
      loader_timeout_seconds = system.config.aos.boot.loaderTimeout;
      efi_filenames = {
        fallback = bootArtifacts.fallbackExecutableName;
        systemd_boot = bootArtifacts.bootManagerExecutableName;
        normal_uki = espUkiFilename;
      };
    };
    budgets = {
      root_mib = budgets.maxRootMiB;
      initrd_mib = budgets.maxInitrdMiB;
      uki_mib = budgets.maxBootExecutableMiB;
      download_mib = budgets.maxDownloadMiB;
      converted_download_mib = budgets.maxConvertedDownloadMiB;
      recovery_bundle_mib = budgets.maxRecoveryBundleMiB;
    };
    tools = {
      ukify = {
        executable = "${buildPackages.systemd.tools}/bin/ukify";
        environment = {};
      };
      systemd_measure = {
        executable = "${buildPackages.systemd}/lib/systemd/systemd-measure";
        environment = {};
      };
      objcopy = {
        executable = "${buildPackages.binutils}/bin/objcopy";
        environment = {};
      };
      mkfs_erofs = {
        executable = "${buildPackages.erofs-utils}/bin/mkfs.erofs";
        environment = {LD_LIBRARY_PATH = "${buildPackages.gcc-libs}/lib";};
      };
      hardlink_tree = {
        executable = "${buildPackages.image-hardlink-tree}/bin/aos-image-hardlink-tree";
        environment = {};
      };
      fsck_erofs = {
        executable = "${buildPackages.erofs-utils}/bin/fsck.erofs";
        environment = {};
      };
      veritysetup = {
        executable = "${buildPackages.cryptsetup}/sbin/veritysetup";
        environment = {};
      };
      qemu_img = {
        executable = "${buildPackages.qemu}/bin/qemu-img";
        environment = {};
      };
      sfdisk = {
        executable = "${buildPackages.util-linux}/sbin/sfdisk";
        environment = {};
      };
      mkfs_vfat = {
        executable = "${buildPackages.dosfstools}/sbin/mkfs.vfat";
        environment = {};
      };
      mcopy = {
        executable = "${buildPackages.mtools}/bin/mcopy";
        environment = {MTOOLS_SKIP_CHECK = "1";};
      };
      zstd = {
        executable = "${buildPackages.zstd}/bin/zstd";
        environment = {};
      };
      xz = {
        executable = "${buildPackages.xz}/bin/xz";
        environment = {};
      };
      cpio = {
        executable = "${buildPackages.cpio}/bin/cpio";
        environment = {};
      };
      tar = {
        executable = "${buildPackages.tar}/bin/tar";
        environment = {};
      };
      openssl = {
        executable = "${buildPackages.openssl}/bin/openssl";
        environment = {};
      };
      sbverify = {
        executable = "${buildPackages.sbsigntools}/bin/sbverify";
        environment = {};
      };
    };
  };

  # Production releases stop at a deterministic, public-only assembly. The
  # coordinator copies these inputs to a new directory, signs through
  # role-bound external providers, and constructs the final disk bytes there.
  # Private material is intentionally neither an argument nor an environment
  # value of this derivation.
  unsignedAssemblyValue = buildPackages.mkDerivation {
    pname = "aos-image-${name}-unsigned-assembly";
    inherit version;
    src = null;
    buildDeps = [buildPackages.coreutils buildPackages.findutils buildPackages.jq buildPackages.tar];
    runtimeDeps = [];
    propagatedDeps = [];
    phases = [
      {
        name = "assemble";
        script = ''
          AOS_ROOTFS=${rootfs} \
          AOS_INITRD=${system.config.system.build.initrd} \
          AOS_INITRD_DEPLOYMENT_BUNDLE=${system.config.system.build.initrdDeploymentBundle} \
          AOS_HOST_DEPLOYMENT_BUNDLE=${system.config.system.build.hostDeploymentBundle} \
          AOS_RECOVERY_ENABLED=${
            if recoveryEnabled
            then "1"
            else "0"
          } \
          ${lib.optionalString recoveryEnabled ''
            AOS_RECOVERY_INITRD_A=${recoveryInitrdA} \
            AOS_RECOVERY_INITRD_B=${recoveryInitrdB} \
            AOS_RECOVERY_OS_RELEASE_A=${bootArtifacts.recoveryOsReleaseA} \
            AOS_RECOVERY_OS_RELEASE_B=${bootArtifacts.recoveryOsReleaseB} \
          ''}AOS_KERNEL_BOOT_IMAGE=${kernel.configuration.bootImage} \
          AOS_KERNEL_CONFIG=${kernel.package}/boot/config-${kernel.configuration.release} \
          AOS_BOOT_MANAGER_EXECUTABLE=${bootArtifacts.bootManagerExecutable} \
          AOS_UKI_STUB_EXECUTABLE=${bootArtifacts.ukiStubExecutable} \
          AOS_UKI_OS_RELEASE=${ukiOsRelease} \
          AOS_DB_CERTIFICATE=${dbCertificate} \
          AOS_MODULE_CERTIFICATE=${moduleCertificate} \
          AOS_PCR_PUBLIC_KEY=${pcrPublicKey} \
          AOS_ENROLLMENT_DIRECTORY=${enrollmentDirectory} \
          AOS_MAX_ROOT_MIB=${toString budgets.maxRootMiB} \
          AOS_MAX_INITRD_MIB=${toString budgets.maxInitrdMiB} \
          AOS_MAX_VERITY_MIB=${toString budgets.maxVerityMiB} \
          AOS_KERNEL_PARAMS=${lib.escapeShellArg kernelParams} \
          AOS_KERNEL_PARAMS_B=${lib.escapeShellArg kernelParamsB} \
          AOS_JQ=${buildPackages.jq}/bin/jq \
          AOS_RECIPE_TEMPLATE_JSON=${lib.escapeShellArg (builtins.toJSON assemblyRecipeTemplate)} \
          "$CONFIG_SHELL" ${./_assemble-unsigned-image.sh}
        '';
      }
    ];
    meta.description = "Public-only unsigned AOS image assembly for ${targetPlatform.system}";
    passthru = {
      inherit assemblyRecipeTemplate;
    };
  };

  imageDrv = pkgs.mkDerivation ({
      inherit targetPlatform;
      name = "aos-image-${name}";
      src = null;

      # Make the runtime closure available to the builder itself. The raw
      # image is the publication root, so it independently enforces every
      # release budget even when callers do not build the focused check.
      buildDeps =
        [
          pkgs.util-linux # sfdisk
          pkgs.e2fsprogs
          pkgs.dosfstools # mkfs.vfat
          pkgs.mtools # mcopy
          pkgs.coreutils
          pkgs.findutils
          pkgs.bash
          pkgs.jq
          pkgs.aos
          pkgs.openssl
          pkgs.zstd
          runtimeClosureAudit
        ]
        ++ lib.optional localSecureBootSigning pkgs.sbsigntools
        ++ lib.optionals recoveryEnabled [
          pkgs.binutils # Native executable with target PE support.
          pkgs.openssl
        ];

      ROOT_IMG = "${rootfs}/root.img";
      ROOT_SIZE_FILE = "${rootfs}/rootfs-size-bytes";
      INITRD = "${system.config.system.build.initrd}/initrd.img";
      UKI_PATH = "${ukiA}/${ukiAStoreFilename}";
      UKI_B_PATH = "${ukiB}/${ukiBStoreFilename}";
      RECOVERY_A_PATH =
        if recoveryEnabled
        then "${recoveryUkiA}/aos-${name}-recovery-a-${version}.efi"
        else "";
      RECOVERY_B_PATH =
        if recoveryEnabled
        then "${recoveryUkiB}/aos-${name}-recovery-b-${version}.efi"
        else "";
      UKI_B_MEASUREMENT_PATH = "${ukiB}/${ukiBStoreFilename}.measurement";
      UKI_B_MEASUREMENT_SIG_PATH = "${ukiB}/${ukiBStoreFilename}.measurement.sig";
      PCR_PUBLIC_KEY =
        if sb.measuredBoot.enable
        then pcrPublicKey
        else "";
      UKI_MEASUREMENT_PATH = "${ukiA}/${ukiAStoreFilename}.measurement";
      UKI_MEASUREMENT_SIG_PATH = "${ukiA}/${ukiAStoreFilename}.measurement.sig";
      IMAGE_NAME = name;
      IMAGE_FILENAME = rawDiskFilename;
      IMAGE_VERSION = version;
      IMAGE_ARCHITECTURE = targetPlatform.constraints.cpu;
      IMAGE_PLATFORM = targetPlatform.system;
      IMAGE_KERNEL_PARAMS = kernelParams;
      IMAGE_ROOT_FS_TYPE = rootFsType;
      MAX_ROOT_MIB = toString budgets.maxRootMiB;
      ROOT_PARTITION_MIB = toString system.config.aos.image.rootPartitionMiB;
      MAX_VERITY_MIB = toString budgets.maxVerityMiB;
      MAX_INITRD_MIB = toString budgets.maxInitrdMiB;
      MAX_UKI_MIB = toString budgets.maxBootExecutableMiB;
      MAX_ESP_MIB = toString budgets.maxFirmwarePartitionMiB;
      MAX_RUNTIME_CLOSURE_MIB = toString budgets.maxRuntimeClosureMiB;
      MAX_DOWNLOAD_MIB = toString budgets.maxDownloadMiB;
      RUNTIME_CLOSURE_REPORT = "${runtimeClosureAudit}/report.json";
      RECOVERY_ENABLE = lib.optionalString recoveryEnabled "1";
      RECOVERY_ABI = toString recovery.abi;
      RECOVERY_CMDLINE = recoveryCmdline;
      RECOVERY_A_ESP_PATH = bootArtifacts.recoveryUkiAEspPath;
      RECOVERY_B_ESP_PATH = bootArtifacts.recoveryUkiBEspPath;
      RECOVERY_ENTRY_A_PATH = bootArtifacts.recoveryEntryAPath;
      RECOVERY_ENTRY_B_PATH = bootArtifacts.recoveryEntryBPath;
      IMAGE_UKI_PATH = bootArtifacts.normalUkiEspPath;
      IMAGE_UKI_FILENAME = espUkiFilename;
      IMAGE_SDBOOT_PATH = bootArtifacts.bootManagerEspPath;
      UKI_MEASURED =
        if sb.measuredBoot.enable
        then "1"
        else "";

      # Secure Boot signing inputs (empty unless enabled). The UKI is
      # already signed by aos-uki; sd-boot is signed here, in place.
      SB_ENABLE =
        if localSecureBootSigning
        then "1"
        else "";
      SB_KEY =
        if localSecureBootSigning
        then sb.dbKey
        else "";
      SB_CERT =
        if sb.enable
        then dbCertificate
        else "";

      phases = [
        {
          name = "build-image";
          script = ''
            AOS_IMAGE_NAME=${lib.escapeShellArg name} \
            AOS_ESP_TREE=${espTree} \
            AOS_EXTRA_FIRMWARE_FREE_MIB=${toString system.config.aos.image.extraFirmwareFreeMiB} \
            AOS_ESP_START_SECTOR=${toString espStartSector} \
            AOS_BASH=${pkgs.bash}/bin/bash \
            AOS_POPULATE_ESP_SH=${./_populate-esp.sh} \
            AOS_VERITY_ENABLED=${
              if verityEnabled
              then "1"
              else "0"
            } \
            AOS_ESP_GUID=${lib.escapeShellArg espGuid} \
            AOS_ROOT_GUID=${lib.escapeShellArg rootGuid} \
            AOS_VERITY_GUID=${lib.escapeShellArg verityGuid} \
            ${pkgs.bash}/bin/bash ${./_build-gpt-image.sh}
          '';
        }
        {
          name = "install";
          script = ''
            AOS_MEASURED_BOOT_ENABLED=${
              if sb.measuredBoot.enable
              then "1"
              else "0"
            } \
            AOS_RECOVERY_ENABLED=${
              if recoveryEnabled
              then "1"
              else "0"
            } \
            AOS_VERITY_ENABLED=${
              if verityEnabled
              then "1"
              else "0"
            } \
            ${lib.optionalString recoveryEnabled ''
              AOS_RECOVERY_ENTRY_A_PATH=${lib.escapeShellArg bootArtifacts.recoveryEntryAPath} \
              AOS_RECOVERY_ENTRY_B_PATH=${lib.escapeShellArg bootArtifacts.recoveryEntryBPath} \
              AOS_SB_DB_KEY=${sb.dbKey} \
              AOS_DB_CERTIFICATE=${dbCertificate} \
            ''}AOS_OPENSSL=${pkgs.openssl}/bin/openssl \
            AOS_DELIVERY_COMPRESSION_ARGS=${lib.escapeShellArg deliveryCompressionArgs} \
            AOS_SFDISK=${pkgs.util-linux}/sbin/sfdisk \
            AOS_BLKID=${pkgs.util-linux}/sbin/blkid \
            AOS_JQ=${pkgs.jq}/bin/jq \
            AOS_IMAGE_METADATA_BIN=${pkgs.aos}/bin/aos-image-metadata \
            AOS_SYSTEM_VARIANT=${lib.escapeShellArg systemVariant} \
            AOS_RAW_METADATA_FILENAME=${lib.escapeShellArg rawMetadataFilename} \
            AOS_RAW_DELIVERY_FILENAME=${lib.escapeShellArg rawDeliveryFilename} \
            AOS_BUDGETS_JSON=${lib.escapeShellArg (builtins.toJSON {
              root = budgets.maxRootMiB;
              verity = budgets.maxVerityMiB;
              initrd = budgets.maxInitrdMiB;
              uki = budgets.maxBootExecutableMiB;
              esp = budgets.maxFirmwarePartitionMiB;
              runtimeClosure = budgets.maxRuntimeClosureMiB;
              download = budgets.maxDownloadMiB;
            })} \
            ${pkgs.bash}/bin/bash ${./_install-gpt-image.sh}
          '';
        }
      ];
    }
    // lib.optionalAttrs verityEnabled {
      # Verity inputs are present only when verity is on, so the
      # non-verity image derivation's environment — and hash — is unchanged.
      VERITY_IMG = "${rootfs}/root.verity";
      VERITY_SIZE_FILE = "${rootfs}/root-verity-size-bytes";
      ROOT_HASH_FILE = "${rootfs}/root.roothash";
      ROOT_HASH_SIG_FILE = "${rootfs}/root.roothash.p7s";
    });
  recoveryBundle =
    if recoveryEnabled
    then
      pkgs.mkDerivation {
        pname = "aos-recovery-bundle";
        inherit version;
        src = null;
        buildDeps = [pkgs.coreutils];
        runtimeDeps = [];
        propagatedDeps = [];
        phases = [
          {
            name = "install";
            script = ''
              destination=$out/aos/recovery
              mkdir -p "$destination"
              for component in \
                root.img root.verity root.roothash \
                uki-a.efi uki-b.efi \
                recovery-a.efi recovery-b.efi \
                recovery-a.conf recovery-b.conf \
                ${rawMetadataFilename} recovery-bundle.json recovery-bundle.json.sig; do
                cp "${imageDrv}/$component" "$destination/$component"
              done
            '';
          }
        ];
      }
    else null;
in {
  finalImage =
    if externalFinalization
    then null
    else imageDrv;
  unsignedAssembly =
    if externalFinalization
    then unsignedAssemblyValue
    else null;
  artifacts = {
    inherit rootfs uki ukiA ukiB ukiAStoreFilename ukiBStoreFilename;
    inherit recoveryInitrdA recoveryInitrdB recoverySlotManifest recoveryUkiA recoveryUkiB recoveryBundle;
  };
}
