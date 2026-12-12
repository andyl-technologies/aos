##! Boots AArch64 Linux and exercises its public hosted C/C++ toolchain.
{
  pkgs,
  llvmVersion ? null,
  rustPackage ? null,
}: let
  buildSystem = pkgs.stdenv.buildPlatform.system;
  targetSystem = "aarch64-linux";
  cross = import ../.. {
    system = buildSystem;
    crossSystem = targetSystem;
  };
  targetPackages = cross.pkgs;
  llvm =
    if llvmVersion == null
    then null
    else targetPackages."llvm-${llvmVersion}";
  rust =
    if rustPackage == null
    then null
    else targetPackages.${rustPackage};
  rustScript =
    if rust == null
    then ""
    else
      import ./_linux-hosted-rust-script.nix {
        inherit rust;
        llvm =
          if rust ? dev
          then targetPackages.llvm
          else null;
      };
  testName =
    if rustPackage != null
    then "linux-hosted-${rustPackage}-vm"
    else if llvmVersion == null
    then "linux-hosted-toolchain-vm"
    else "linux-hosted-llvm-${llvmVersion}-vm";
  llvmScript =
    if llvm == null
    then ""
    else
      import ./_linux-hosted-llvm-script.nix {
        inherit llvm;
        inherit (targetPackages) glibc;
        gcc = targetPackages.gccUnwrapped;
      };
  targetKernel = targetPackages.linux;
  empty = targetPackages.writeTextFile {
    name = "linux-hosted-toolchain-vm-empty";
    text = "";
  };
  fakeSystem.config.system.build = {
    toplevel = empty;
    kernel = targetKernel;
    systemdSystemPresets = empty;
  };
  initScript = cross.buildPackages.writeTextFile {
    name = "${testName}-init";
    destination = "/init";
    executable = true;
    text =
      builtins.replaceStrings
      [
        "@targetBash@"
        "@targetCc@"
        "@targetGcc@"
        "@targetBinutils@"
        "@targetCoreutils@"
        "@targetGrep@"
        "@targetUtilLinux@"
        "@targetGlibcBin@"
        "@targetPerl@"
        "@llvmScript@"
        "@rustScript@"
      ]
      [
        "${targetPackages.bash}"
        "${targetPackages.cc}"
        "${targetPackages.gcc}"
        "${targetPackages.binutils}"
        "${targetPackages.coreutils}"
        "${targetPackages.grep}"
        "${targetPackages.util-linux}"
        "${targetPackages.glibc.bin}"
        "${targetPackages.perl}"
        llvmScript
        rustScript
      ]
      (builtins.readFile ./_linux-hosted-toolchain-script.sh);
  };
  rootfs = import ../../pkgs/system/_systemd-abilities/platform/_rootfs-builder.nix {
    pkgs = cross.buildPackages;
    lib = cross.lib;
    closureInfoFor = cross.lib.build.closureInfo {pkgs = cross.buildPackages;};
    system = fakeSystem;
    kernel = {
      package = targetKernel;
      configuration.moduleTree = "${targetKernel}/lib/modules";
    };
    pname = "${testName}-rootfs";
    shrinkToFit = false;
    minSizeMiB = 2048;
    extraClosures =
      [
        targetPackages.bash
        targetPackages.cc
        targetPackages.coreutils
        targetPackages.grep
        targetPackages.util-linux
        targetPackages.glibc.bin
      ]
      ++ (
        if llvm == null
        then []
        else [llvm targetPackages.glibc targetPackages.glibc.dev targetPackages.glibc.static]
      )
      ++ (
        if rust == null
        then []
        else [rust] ++ pkgs.lib.optional (rust ? dev) rust.dev
      );
    symlinkFarmPkgs = [];
    postPopulate = ''
      ln -s ../usr/lib/aos/nix/store rootfs/nix/store
      cp ${initScript}/init rootfs/init
      chmod 0755 rootfs/init
    '';
  };
in
  # Explicit output selection must publish the same completed utility output
  # as the package attribute, not an earlier construction-stage bin output.
  assert targetPackages.glibc.bin.drvPath == targetPackages.glibc.drvPath;
    pkgs.mkDerivation {
      pname = testName;
      version = "0";
      src = null;
      buildDeps = [
        pkgs.qemu
        pkgs.coreutils
        pkgs.grep
      ];
      phases = [
        {
          name = "run";
          script = ''
            cp ${rootfs}/root.img root.img
            chmod u+w root.img

            qemu_status=0
            timeout 600 qemu-system-aarch64 \
              -machine virt \
              -cpu cortex-a72 \
              -accel tcg \
              -smp 4 \
              -m 2048 \
              -kernel ${targetKernel}/boot/vmlinuz-* \
              -drive file=root.img,format=raw,if=virtio \
              -append 'root=/dev/vda rw rootwait init=/init console=ttyAMA0 sysrq_always_enabled=1 panic=1' \
              -nographic \
              -no-reboot \
              -monitor none \
              > serial.log 2>&1 || qemu_status=$?

            tr -d '\r' < serial.log
            if ! grep -Fq AOS_HOSTED_TOOLCHAIN_VM_PASS serial.log; then
              echo "hosted toolchain guest failed before its completion marker (QEMU status $qemu_status)" >&2
              exit 1
            fi
            mkdir -p "$out"
            cp serial.log "$out/"
          '';
        }
      ];
    }
