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
          script = ''
            mkdir -p $out
            zstd -d --no-progress \
              ${rawImage}/${plan.rawDiskFilename} \
              -o image.raw
            # VHD defaults to CHS rounding, which would change GPT geometry.
            qemu-img convert -f raw -O ${formatFlag} ${lib.optionalString (formatFlag == "vpc") "-o force_size=on"} \
              image.raw \
              $out/aos-${systemName}.${format}

            filename="$IMAGE_FILENAME"
            byte_size=$(stat -c %s "$out/$filename")
            max_download_mib=${toString maxConvertedDownloadMiB}
            if [ "$byte_size" -gt $(( max_download_mib * 1048576 )) ]; then
              echo "$IMAGE_FORMAT image is $byte_size bytes and exceeds its $max_download_mib MiB download contract" >&2
              exit 1
            fi
            sha256=$(sha256sum "$out/$filename" | cut -d ' ' -f1)
            virtual_size=$(${buildPackages.qemu}/bin/qemu-img info --output=json "$out/$filename" \
              | ${buildPackages.jq}/bin/jq -er '.["virtual-size"]')
            expected_virtual_size=$(${buildPackages.jq}/bin/jq -er '.virtualSizeBytes' ${rawImage}/${plan.rawDeliveryFilename})
            if [ "$virtual_size" -ne "$expected_virtual_size" ]; then
              echo "converted image virtual size does not match the raw logical disk" >&2
              exit 1
            fi
            ${buildPackages.jq}/bin/jq -S \
              --arg format "$IMAGE_FORMAT" \
              --arg filename "$filename" \
              --arg mediaType "$IMAGE_MEDIA_TYPE" \
              --arg sha256 "$sha256" \
              --argjson byteSize "$byte_size" \
              --argjson maxDownloadMiB "$max_download_mib" \
              --argjson expectedVirtualSize "$expected_virtual_size" \
              --argjson compatibleTargets "$IMAGE_TARGETS_JSON" \
              '.format = $format
               | .filename = $filename
               | .schemaVersion = 2
               | .mediaType = $mediaType
               | .compression = "none"
               | .byteSize = $byteSize
               | .artifactBudgetsMiB.download = $maxDownloadMiB
               | .sha256 = $sha256
               | .compatibleTargets = $compatibleTargets
               | .virtualSizeBytes = $expectedVirtualSize' \
              ${rawImage}/${plan.rawDeliveryFilename} > $out/${convertedDeliveryFilename}
            cp ${rawImage}/${plan.rawMetadataFilename} $out/${convertedMetadataFilename}

          '';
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
