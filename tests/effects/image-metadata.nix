##! Exercises the canonical build serializer with actual signed file artifacts.
##! The PE fixture tests metadata production; it does not claim boot readiness.
{pkgs}:
pkgs.mkDerivation {
  pname = "native-image-metadata-check";
  version = "0";
  src = null;
  buildDeps = [pkgs.aos pkgs.coreutils pkgs.util-linux pkgs.dosfstools pkgs.mtools pkgs.systemd pkgs.erofs-utils pkgs.cryptsetup pkgs.openssl pkgs.sbsigntools pkgs.jq pkgs.zstd];
  phases = [
    {
      name = "check";
      script = ''
        export AOS_IMAGE_METADATA="${pkgs.aos}/bin/aos-image-metadata"
        export BLKID="${pkgs.util-linux}/sbin/blkid"
        export EFI_STUB="${pkgs.systemd}/lib/systemd/boot/efi/linuxx64.efi.stub"
        export JQ="${pkgs.jq}/bin/jq"
        export MCOPY="${pkgs.mtools}/bin/mcopy"
        export MKFS_EROFS="${pkgs.erofs-utils}/bin/mkfs.erofs"
        export MKFS_VFAT="${pkgs.dosfstools}/sbin/mkfs.vfat"
        export OPENSSL="${pkgs.openssl}/bin/openssl"
        export SBSIGN="${pkgs.sbsigntools}/bin/sbsign"
        export SBVERIFY="${pkgs.sbsigntools}/bin/sbverify"
        export SFDISK="${pkgs.util-linux}/sbin/sfdisk"
        export VERITYSETUP="${pkgs.cryptsetup}/sbin/veritysetup"
        export ZSTD="${pkgs.zstd}/bin/zstd"

        exec "$CONFIG_SHELL" ${./_image-metadata.sh}
      '';
    }
  ];
}
