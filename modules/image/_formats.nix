##! modules/image/_formats.nix — Disk image format conversion and file projections
##!
##! Private helper imported by `modules/image/default.nix`. Converts the
##! provider's raw disk image into delivery formats (`qcow2`, `vmdk`, `vhd`)
##! and projects single-file canonical publication outputs from each bundle.
{
  lib,
  buildPackages,
  systemName,
  plan,
  maxConvertedDownloadMiB,
}: let
  rawImage = plan.rawImage;
  convertedMetadataFilename = "image-info.json";
  convertedDeliveryFilename = "image-delivery.json";

  # Convert a raw image to another format via qemu-img and emit a per-format
  # delivery envelope. The provider contract remains byte-for-byte identical
  # across encodings; only delivery facts describe the converted bytes.
  convertImage = {
    format,
    formatFlag,
    mediaType,
    targets,
  }:
    buildPackages.mkDerivation {
      name = "aos-image-${systemName}-${format}";
      src = null;
      buildDeps = [buildPackages.qemu buildPackages.coreutils buildPackages.jq buildPackages.zstd];
      IMAGE_FORMAT = format;
      IMAGE_FILENAME = "aos-${systemName}.${format}";
      IMAGE_MEDIA_TYPE = mediaType;
      IMAGE_TARGETS_JSON = builtins.toJSON targets;
      phases = [
        {
          name = "convert";
          script =
            ''
              RAW_IMAGE=${lib.escapeShellArg "${rawImage}"}
              RAW_DISK_FILENAME=${lib.escapeShellArg plan.rawDiskFilename}
              RAW_DELIVERY_FILENAME=${lib.escapeShellArg plan.rawDeliveryFilename}
              RAW_METADATA_FILENAME=${lib.escapeShellArg plan.rawMetadataFilename}
              CONVERTED_DELIVERY_FILENAME=${lib.escapeShellArg convertedDeliveryFilename}
              CONVERTED_METADATA_FILENAME=${lib.escapeShellArg convertedMetadataFilename}
              FORMAT_FLAG=${lib.escapeShellArg formatFlag}
              MAX_DOWNLOAD_MIB=${lib.escapeShellArg (toString maxConvertedDownloadMiB)}
              QEMU_IMG=${lib.escapeShellArg "${buildPackages.qemu}/bin/qemu-img"}
              JQ=${lib.escapeShellArg "${buildPackages.jq}/bin/jq"}
            ''
            + builtins.readFile ./_convert-format.sh;
        }
      ];
      meta = {
        description = "AOS ${systemName} image (${format})";
      };
    };

  # Project one immutable file from a compatibility bundle into a canonical
  # file-valued store output. Nix serializes this output as a root regular
  # file, so registry consumers never have to enumerate a directory to find
  # the artifact they authenticated.
  projectFile = {
    name,
    source,
    description,
  }:
    buildPackages.mkDerivation {
      inherit name;
      src = null;
      buildDeps = [buildPackages.coreutils];
      outputChecks.out = {};
      unsafeDiscardReferences.out = true;
      phases = [
        {
          name = "install";
          script = ''
            rmdir "$out"
            cp --reflink=auto ${source} "$out"
          '';
        }
      ];
      meta = {inherit description;};
    };

  convertedImages = let
    finish = baseImage:
      plan.finishConvertedImage {
        inherit baseImage;
        metadataFilename = convertedMetadataFilename;
      };
  in {
    qcow2 = finish (convertImage {
      format = "qcow2";
      formatFlag = "qcow2";
      mediaType = "application/vnd.aos.disk-image.qcow2";
      targets = ["qemu-kvm" "openstack"];
    });
    vmdk = finish (convertImage {
      format = "vmdk";
      formatFlag = "vmdk";
      mediaType = "application/x-vmdk";
      targets = ["vmware"];
    });
    vhd = finish (convertImage {
      format = "vhd";
      formatFlag = "vpc";
      mediaType = "application/vnd.aos.disk-image.vhd";
      targets = ["hyper-v"];
    });
  };

  artifactFor = format: bundle: diskFilename: metadataFilename: {
    disk = projectFile {
      name = "aos-image-${systemName}-${format}-disk";
      source = "${bundle}/${diskFilename}";
      description = "AOS ${systemName} ${format} disk artifact";
    };
    info = projectFile {
      name = "aos-image-${systemName}-${format}-info";
      source = "${bundle}/${metadataFilename}";
      description = "AOS ${systemName} ${format} image metadata";
    };
    delivery = projectFile {
      name = "aos-image-${systemName}-${format}-delivery";
      source = "${bundle}/${
        if format == "raw"
        then plan.rawDeliveryFilename
        else convertedDeliveryFilename
      }";
      description = "AOS ${systemName} ${format} delivery metadata";
    };
  };
in {
  inherit
    artifactFor
    convertImage
    convertedDeliveryFilename
    convertedImages
    convertedMetadataFilename
    projectFile
    ;
}
