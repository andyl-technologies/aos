# lib/testing/firecracker.nix — Firecracker-based headless microVM test harness
#
# Architecture:
#   1. Build a minimal rootfs ext4 image with Nix store closures
#      (uses mkfs.ext4 -d — no losetup/mount, sandbox-compatible)
#   2. Boot Firecracker with --no-api --config-file (no REST API)
#   3. Init runs assertions from a separate read-only virtio input disk
#   4. Serial console (Firecracker stdout) captures test output
#   5. Init prints TEST_RESULT:PASS or TEST_RESULT:FAIL to /dev/ttyS0
#   6. Init triggers SysRq reboot (echo b > /proc/sysrq-trigger) for clean FC exit
#
# Requirements:
#   - Kernel with built-in: VIRTIO_MMIO, VIRTIO_BLK, EXT4_FS, SERIAL_8250,
#     DEVTMPFS, DEVTMPFS_MOUNT, TMPFS, PROC_FS, SYSFS
#   - Uncompressed vmlinux ELF kernel image (not bzImage/vmlinuz)
#   - requiredSystemFeatures = [ "kvm" ] on the builder
#   - Firecracker binary (pkgs.firecracker)
{
  pkgs,
  lib,
}: let
  bootstrapTools = pkgs.bootstrapTools;
  bashPkg = pkgs.bash;
  coreutilsPkg = pkgs.coreutils;
  utilLinuxPkg = pkgs.util-linux;
  kernel = pkgs.linux;
  imageMetadata = import ../build/image-metadata.nix {inherit pkgs;};

  # Compile outside runtime image assembly: the compiler wrapper embeds $out/lib
  # in RPATHs, so a runtime scratch output would make the base irreproducible.
  rebootHelper = pkgs.mkDerivation {
    pname = "fc-reboot-helper";
    version = "0";
    src = null;
    phases = [
      {
        name = "build";
        script = ''
          cat > reboot.c <<'SOURCE'
          #include <stdio.h>
          #include <sys/reboot.h>
          #include <unistd.h>

          int main(void) {
            sync();
            if (reboot(RB_AUTOBOOT) != 0) {
              perror("reboot");
              return 1;
            }
            return 0;
          }
          SOURCE
          mkdir -p "$out/bin"
          cc reboot.c -o "$out/bin/reboot"
        '';
      }
    ];
  };

  # -------------------------------------------------------------------------
  # Build a minimal rootfs ext4 image for headless Firecracker tests
  # -------------------------------------------------------------------------
  # Uses closure-info to discover the Nix store closure, then
  # creates an ext4 image populated via mkfs.ext4 -d (no mount needed).

  mkFirecrackerRootfs = {
    development ? false,
    rootfsDeps,
    extraWritableMiB ? 0,
  }: let
    # Callers describe their runtime needs without having to know which
    # packages the harness itself supplies.  Deduplicate at that boundary so
    # an explicit dependency that is also a harness dependency does not create
    # duplicate reference-graph roots.
    allDeps = lib.unique (
      rootfsDeps
      ++ [
        bashPkg
        coreutilsPkg
        pkgs.grep
        utilLinuxPkg
        bootstrapTools
        rebootHelper
      ]
    );

    regInfo = import ../build/closure-info.nix {inherit pkgs lib;} {
      rootPaths = allDeps;
      pname = "fc-rootfs-closure-info";
    };

    # Build PATH entries for all deps — include both bin/ and sbin/
    depPaths = builtins.concatStringsSep ":" (
      builtins.concatMap (
        dep: let
          base = builtins.toString dep;
        in [
          "${base}/bin"
          "${base}/sbin"
        ]
      )
      allDeps
    );

    # Split libc paths for compilation inside the VM
    libc = pkgs.glibc;
    libcDev = libc.dev or libc;

    initScript =
      builtins.replaceStrings
      ["@depPaths@" "@libcDev@" "@libc@" "@bashPkg@"]
      [depPaths "${libcDev}" "${libc}" "${bashPkg}"]
      (builtins.readFile ./_firecracker-init.sh);

    # Keep the stable boot harness separate from the per-test input volume.
    initScriptFile = pkgs.writeTextFile {
      name = "fc-init";
      text = initScript;
      destination = "/init";
      executable = true;
    };

    rootfsBuildScript =
      builtins.replaceStrings
      [
        "@imageMetadataCommand@"
        "@imageMetadataEnvironment@"
        "@imageMetadataExt4Options@"
      ]
      [
        imageMetadata.command
        imageMetadata.environment
        imageMetadata.ext4Options
      ]
      (builtins.readFile ./_firecracker-rootfs.sh);
  in
    (
      if (pkgs.sharedImageCacheDir or null) == null || !development
      then pkgs.mkDerivation
      else (import ./image-recipe.nix {inherit pkgs lib;}) {}
    ) {
      pname = "fc-rootfs-base";
      version = "0";
      src = null;

      buildDeps = [
        pkgs.e2fsprogs
        pkgs.coreutils
        pkgs.fakeroot
        pkgs.python3
      ];

      AOS_BASH = builtins.toString bashPkg;
      COREUTILS = builtins.toString coreutilsPkg;
      UTIL_LINUX = builtins.toString utilLinuxPkg;
      BOOTSTRAP = builtins.toString bootstrapTools;
      REGINFO = builtins.toString regInfo;
      REBOOT_HELPER = builtins.toString rebootHelper;
      INIT_SCRIPT_FILE = builtins.toString initScriptFile;
      EXTRA_WRITABLE_MIB = toString extraWritableMiB;
      ROOTFS_DEPS = builtins.concatStringsSep " " (map builtins.toString rootfsDeps);

      phases = [
        {
          name = "build-rootfs";
          script = rootfsBuildScript;
        }
      ];
    };
  # Assertions use a small read-only virtio block device on both supported VMMs.
  mkFirecrackerTestInput = testScript:
    pkgs.mkDerivation {
      pname = "fc-test-input";
      version = "0";
      src = null;
      test = "set -e\n" + testScript;
      passAsFile = ["test"];
      buildDeps = [pkgs.e2fsprogs pkgs.coreutils pkgs.fakeroot pkgs.python3];
      phases = [
        {
          name = "input";
          script = ''
            mkdir -p input "$out"
            cp "$testPath" input/test
            image_mib=$(( ($(stat -c %s input/test) + 1048575) / 1048576 + 8 ))
            ${imageMetadata.environment}
            IMAGE_UUID=$(${imageMetadata.command} tree aos-headless-test input)
            fakeroot -- mkfs.ext4 ${imageMetadata.ext4Options} -d input -L aos-test -m 0 -q "$out/test.img" "''${image_mib}M"
          '';
        }
      ];
    };
in {
  inherit mkFirecrackerRootfs mkFirecrackerTestInput;
}
