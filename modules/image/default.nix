##! Provider-neutral immutable disk image policy and format assembly.
##!
##! The exact checked image-builder binding produces the raw image plan. This
##! module converts the selected raw artifact into delivery formats without
##! interpreting its root filesystem or bootloader layout.
##!
##! Supported formats:
##!   raw      — zstd-compressed raw GPT disk image (base, bootable via dd or losetup)
##!   raw-xz   — xz-compressed raw GPT disk image
##!   qcow2    — QEMU copy-on-write (KVM, OpenStack, Proxmox)
##!   qcow2-xz — xz-compressed QCOW2 image
##!   vmdk     — VMware/vSphere
##!   vmdk-xz  — xz-compressed VMDK image
##!   vhd      — Azure/Hyper-V
##!   vhd-xz   — xz-compressed VHD image
{
  config,
  lib,
  pkgs,
  ...
}: let
  # Conversion tools execute on the build machine; image payloads stay target-specific.
  buildPackages = pkgs.buildPackages or pkgs;
  targetPlatform = pkgs.stdenv.hostPlatform;
  cfg = config.aos.image;
  buildingImage = cfg.enable && lib.attrByPath ["aos" "config" "evaluationMode"] "image-build" config == "image-build";
  externalFinalization = config.aos.boot.secureBoot.externalFinalization.enable;
  positiveMiB = default: description:
    lib.mkOption {
      type = lib.types.addCheck lib.types.int (value: value > 0);
      inherit default description;
    };
  runtimeRoots =
    [config.system.build.toplevel config.aos.kernel.selected.package]
    ++ cfg.hostConfigClosures;
  runtimeClosureAudit = lib.build.runtimeClosureAudit {
    inherit pkgs;
    roots = runtimeRoots;
    name = config.aos.system.name;
    maxClosureMiB = cfg.budgets.maxRuntimeClosureMiB;
    maxDevelopmentPayloadMiB = cfg.budgets.maxDevelopmentPayloadMiB;
    allowTestArtifacts = cfg.allowTestArtifacts;
    testArtifactRoots = cfg.testArtifactRoots;
  };

  platform = cfg.platform;
  # Output validation must not force the image plan from toplevel assertions:
  # constructing that plan itself retains the checked toplevel derivation.
  plan =
    if
      cfg.plan.finalization
      == (
        if externalFinalization
        then "external"
        else "self-contained"
      )
    then cfg.plan
    else throw "selected image plan finalization must match the configured finalization mode";
  rawImage = plan.rawImage;
  formats = import ./_formats.nix {
    inherit lib buildPackages plan;
    systemName = config.aos.system.name;
    maxRawDownloadMiB = cfg.budgets.maxDownloadMiB;
    maxConvertedDownloadMiB = cfg.budgets.maxConvertedDownloadMiB;
    deliveryXzCompressionLevel = cfg.deliveryXzCompressionLevel;
  };
  inherit
    (formats)
    artifactFor
    convertedImages
    convertedMetadataFilename
    ;
in {
  imports = [./_platform.nix];

  options.aos.image = {
    ## Whether to build disk images for this system variant.
    enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Whether to build disk images for this system variant.";
    };

    erofsCompressionLevel = lib.mkOption {
      type = lib.types.int;
      default = 19;
      description = ''
        Zstandard compression level used for EROFS root images. Production
        keeps level 19 for distribution size; VM-test variants may select a
        faster level without changing the filesystem or boot semantics.
      '';
    };

    deliveryCompressionLevel = lib.mkOption {
      type = lib.types.addCheck lib.types.int (value: value >= 1 && value <= 22);
      default = 22;
      description = ''
        Zstandard compression level used for the compressed raw delivery disk
        image (`aos-<name>.img.zst`). Levels 20 and above enable `--ultra`.
        Production keeps level 22 for distribution size; VM and fleet test
        images may select a faster level without changing the logical disk or
        boot semantics.
      '';
    };

    deliveryXzCompressionLevel = lib.mkOption {
      type = lib.types.addCheck lib.types.int (value: value >= 0 && value <= 9);
      default = 6;
      description = ''
        XZ compression preset (0-9) used for `.xz`-compressed delivery disk
        images (`raw-xz`, `qcow2-xz`, `vmdk-xz`, `vhd-xz`). Uses single-threaded
        CRC64 framing for bit-for-bit reproducibility in Nix sandboxes.
      '';
    };

    extraFirmwareFreeMiB = lib.mkOption {
      type = lib.types.int;
      default = 0;
      internal = true;
      description = ''
        Additional free space reserved in the firmware partition for tests that exercise
        temporary boot artifacts outside the production publication
        transaction.
      '';
    };

    rootPartitionMiB = positiveMiB 1024 ''
      Fixed capacity in MiB of each immutable A/B root partition. This is
      independent of budgets.maxRootMiB so devices retain update headroom
      without weakening the root artifact growth gate.
    '';

    hostConfigClosures = lib.mkOption {
      type = lib.types.listOf lib.types.package;
      default = [];
      internal = true;
      description = ''
        Package closures retained in the immutable image for authenticated
        host configuration to select at runtime. These packages are not added
        to the generation-zero manifest or the interactive command path.
      '';
    };

    allowTestArtifacts = lib.mkOption {
      type = lib.types.bool;
      default = false;
      internal = true;
      description = ''
        Whether this explicitly test-only image may retain guest agents and
        development Secure Boot keys in its runtime closure.
      '';
    };

    testArtifactRoots = lib.mkOption {
      type = lib.types.listOf lib.types.package;
      default = [];
      internal = true;
      description = ''
        Explicit package closures permitted to contain otherwise forbidden
        runtime artifacts in an image with allowTestArtifacts enabled. The
        artifacts remain included in all closure and development-size budgets.
      '';
    };

    budgets = {
      maxRootMiB = positiveMiB 512 "Maximum immutable root payload size.";
      maxVerityMiB = positiveMiB 16 "Maximum dm-verity tree size and capacity of each A/B hash partition.";
      maxInitrdMiB = positiveMiB 160 "Maximum selected early-boot artifact size.";
      # AArch64 carries an uncompressed kernel image and a larger runtime closure.
      maxBootExecutableMiB = positiveMiB (
        if targetPlatform.constraints.cpu == "aarch64"
        then 192
        else 160
      ) "Maximum selected boot executable size.";
      maxFirmwarePartitionMiB = positiveMiB (
        if targetPlatform.constraints.cpu == "aarch64"
        then 416
        else 384
      ) "Firmware partition capacity, including two boot executables and update headroom.";
      maxRuntimeClosureMiB = positiveMiB (
        if targetPlatform.constraints.cpu == "aarch64"
        then 896
        else 768
      ) "Maximum NAR size of the system toplevel runtime closure.";
      maxDevelopmentPayloadMiB = positiveMiB 48 "Maximum headers, static archives, and build metadata retained in the image runtime closure.";
      maxDownloadMiB = positiveMiB 640 "Maximum compressed raw disk-image object size.";
      maxConvertedDownloadMiB = positiveMiB cfg.budgets.maxDownloadMiB "Maximum uncompressed or XZ-compressed qcow2, VMDK, or VHD disk-image object size.";
      maxRecoveryBundleMiB = positiveMiB cfg.budgets.maxDownloadMiB "Maximum compressed recovery archive size.";
    };
  };

  options.system.build.image = {
    raw = lib.mkOption {
      type = lib.types.package;
      description = "Selected provider's zstd-compressed raw disk image.";
    };
    raw-xz = lib.mkOption {
      type = lib.types.package;
      description = "Selected provider's xz-compressed raw disk image.";
    };
    qcow2 = lib.mkOption {
      type = lib.types.package;
      description = "QCOW2 image (QEMU/KVM, OpenStack, Proxmox).";
    };
    qcow2-xz = lib.mkOption {
      type = lib.types.package;
      description = "XZ-compressed QCOW2 image (QEMU/KVM, OpenStack, Proxmox).";
    };
    vmdk = lib.mkOption {
      type = lib.types.package;
      description = "VMDK image (VMware/vSphere).";
    };
    vmdk-xz = lib.mkOption {
      type = lib.types.package;
      description = "XZ-compressed VMDK image (VMware/vSphere).";
    };
    vhd = lib.mkOption {
      type = lib.types.package;
      description = "VHD image (Azure/Hyper-V).";
    };
    vhd-xz = lib.mkOption {
      type = lib.types.package;
      description = "XZ-compressed VHD image (Azure/Hyper-V).";
    };
  };

  options.system.build.unsignedImageAssembly = lib.mkOption {
    type = lib.types.nullOr lib.types.package;
    default = null;
    readOnly = true;
    description = ''
      Deterministic public-only inputs for external production image
      finalization. Final image outputs remain absent until the coordinator
      has completed and independently verified every signing operation.
    '';
  };

  options.system.build.imageArtifacts = lib.mkOption {
    type = lib.types.attrsOf (lib.types.attrsOf lib.types.package);
    description = ''
      Canonical file-valued disk and metadata outputs for each image format.
      Compatibility bundles remain under system.build.image while callers
      migrate to these unambiguous publication inputs.
    '';
  };

  options.system.build.initialBootExecutable = lib.mkOption {
    type = lib.types.package;
    description = "Selected provider's initial immutable boot executable.";
  };

  options.system.build.recoveryBootExecutableA = lib.mkOption {
    type = lib.types.nullOr lib.types.package;
    default = null;
    description = "Selected provider's recovery boot executable for slot A.";
  };

  options.system.build.recoveryBootExecutableB = lib.mkOption {
    type = lib.types.nullOr lib.types.package;
    default = null;
    description = "Selected provider's recovery boot executable for slot B.";
  };

  options.system.build.recoveryBundle = lib.mkOption {
    type = lib.types.nullOr lib.types.package;
    default = null;
    description = "Authenticated fixed-layout payload for removable recovery media.";
  };

  options.system.build.installBundle = lib.mkOption {
    type = lib.types.nullOr lib.types.package;
    default = null;
    readOnly = true;
    description = "Selected image builder's guarded bare-metal installation bundle.";
  };

  config = lib.mkMerge [
    {
      assertions = [
        {
          assertion = !buildingImage || platform != null;
          message = "aos.image.enable requires exactly one checked image-builder binding";
        }
        {
          assertion = cfg.allowTestArtifacts || cfg.testArtifactRoots == [];
          message = "aos.image.testArtifactRoots requires aos.image.allowTestArtifacts = true";
        }
        {
          assertion = cfg.rootPartitionMiB >= cfg.budgets.maxRootMiB;
          message = "aos.image.rootPartitionMiB must be at least aos.image.budgets.maxRootMiB";
        }
        {
          assertion = cfg.extraFirmwareFreeMiB >= 0;
          message = "aos.image.extraFirmwareFreeMiB must not be negative";
        }
      ];
    }
    (lib.mkIf (buildingImage && platform != null) {
      aos.image.plan = platform.build {
        inherit (pkgs) mkDerivation writeTextFile;
        closureInfoFor = lib.build.closureInfo {inherit pkgs;};
        targetPlatform = pkgs.stdenv.hostPlatform;
        inputs = {
          kernel = config.aos.kernel.selected;
          managerConfiguration = config.system.build.managerConfiguration;
          managerRootfsPlan = config.aos.manager.selected.configuration.rootfs;
          name = config.aos.system.name;
          inherit runtimeClosureAudit;
        };
      };
      system.build.unsignedImageAssembly =
        if externalFinalization
        then plan.unsignedAssembly
        else null;
      system.build.checks.runtime-closure = runtimeClosureAudit;
      system.build.installBundle = plan.installBundle;
    })
    (lib.mkIf (buildingImage && platform != null && !externalFinalization) {
      system.build.image = {
        raw = rawImage;
        inherit (convertedImages) raw-xz qcow2 qcow2-xz vmdk vmdk-xz vhd vhd-xz;
      };
      system.build.imageArtifacts = {
        raw = artifactFor "raw" rawImage plan.rawDiskFilename plan.rawMetadataFilename;
        raw-xz = artifactFor "raw-xz" convertedImages.raw-xz "aos-${config.aos.system.name}.img.xz" convertedMetadataFilename;
        qcow2 = artifactFor "qcow2" convertedImages.qcow2 "aos-${config.aos.system.name}.qcow2" convertedMetadataFilename;
        qcow2-xz = artifactFor "qcow2-xz" convertedImages.qcow2-xz "aos-${config.aos.system.name}.qcow2.xz" convertedMetadataFilename;
        vmdk = artifactFor "vmdk" convertedImages.vmdk "aos-${config.aos.system.name}.vmdk" convertedMetadataFilename;
        vmdk-xz = artifactFor "vmdk-xz" convertedImages.vmdk-xz "aos-${config.aos.system.name}.vmdk.xz" convertedMetadataFilename;
        vhd = artifactFor "vhd" convertedImages.vhd "aos-${config.aos.system.name}.vhd" convertedMetadataFilename;
        vhd-xz = artifactFor "vhd-xz" convertedImages.vhd-xz "aos-${config.aos.system.name}.vhd.xz" convertedMetadataFilename;
      };
      system.build.checks.image-budget = plan.budgetCheck;
      system.build.initialBootExecutable = plan.initialBootExecutable;
      system.build.recoveryInitrd = lib.mkIf config.aos.boot.recovery.enable plan.recoveryInitrd;
      system.build.recoverySlotManifest = lib.mkIf config.aos.boot.recovery.enable plan.recoverySlotManifest;
      system.build.recoveryBootExecutableA = lib.mkIf config.aos.boot.recovery.enable plan.recoveryBootExecutableA;
      system.build.recoveryBootExecutableB = lib.mkIf config.aos.boot.recovery.enable plan.recoveryBootExecutableB;
      system.build.recoveryBundle = lib.mkIf config.aos.boot.recovery.enable plan.recoveryBundle;
      system.build.installerMedia = lib.mkIf config.aos.image.installer.media plan.installerMedia;
    })
  ];
}
