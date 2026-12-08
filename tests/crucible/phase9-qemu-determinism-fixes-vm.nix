# Live end-to-end verification of all five M3 QEMU determinism fixes inside the
# Nix sandbox using real qemu-system-x86_64 and qemu-system-aarch64 under -accel sim.
{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
  attrPath ? "checks.crucible.phase9.gates.qemuDeterminismFixesVm",
}: let
  guestBinary = pkgs.mkDerivation {
    pname = "crucible-phase9-qemu-determinism-fixes-guest";
    version = "0";
    src = null;

    phases = [
      {
        name = "build-guest";
        script = ''
          set -eu
          mkdir -p "$out/bin"
          cc -std=gnu11 -O2 -Wall -Wextra -Werror \
            ${./_qemu-determinism-fixes-guest.c} \
            -o "$out/bin/determinism-fixes-guest"
        '';
      }
    ];
  };

  initramfs = pkgs.mkDerivation {
    pname = "crucible-phase9-qemu-determinism-fixes-initramfs";
    version = "0";
    src = null;

    buildDeps = [
      pkgs.coreutils
      pkgs.cpio
      pkgs.findutils
      pkgs.grep
      pkgs.pigz
    ];

    exportReferencesGraph = [
      "closure-guest"
      guestBinary
    ];

    phases = [
      {
        name = "build-initramfs";
        script = ''
          set -eu

          grep -h '^/nix/store/' closure-guest | sort -u > closure-paths

          mkdir -p root/nix/store root/proc root/sys root/dev root/mnt root/tmp
          while IFS= read -r store_path; do
            cp -a "$store_path" root"$store_path"
          done < closure-paths

          # Execute the probe binary directly as PID 1 to keep boot fast and minimal.
          ln -sfn ${guestBinary}/bin/determinism-fixes-guest root/init

          mkdir -p "$out"
          (
            cd root
            find . -print0 \
              | LC_ALL=C sort -z \
              | cpio --quiet -o -H newc -R +0:+0 --reproducible --null \
              | pigz -9 -n -p "''${NIX_BUILD_CORES:-1}" > "$out/initrd.img"
          )
          test -s "$out/initrd.img"
        '';
      }
    ];
  };

  aarch64Guest = pkgs.mkDerivation {
    pname = "crucible-phase9-qemu-determinism-fixes-aarch64-guest";
    version = "0";
    src = null;

    buildDeps = [
      pkgs.coreutils
      pkgs.llvm
    ];

    phases = [
      {
        name = "build-aarch64-guest";
        script = ''
          set -eu
          mkdir -p "$out"
          ${pkgs.llvm}/bin/clang --no-default-config \
            --target=aarch64-none-elf \
            -c ${./_qemu-determinism-fixes-aarch64.S} \
            -o aarch64-guest.o
          ${pkgs.llvm}/bin/ld.lld \
            -T ${./_qemu-determinism-fixes-aarch64.ld} \
            aarch64-guest.o \
            -o "$out/aarch64-guest.elf"
          test -s "$out/aarch64-guest.elf"
        '';
      }
    ];
  };

  kernel = pkgs.linux-crucible;
in
  pkgs.mkDerivation {
    pname = "crucible-phase9-qemu-determinism-fixes-vm";
    version = "0";
    src = null;

    buildDeps = [
      pkgs.coreutils
      pkgs.glib.dev
      pkgs.grep
      pkgs.python3
      aarch64Guest
      initramfs
      kernel
      qemuPackage
    ];

    phases = [
      {
        name = "run-qemu-determinism-fixes";
        script = ''
          set -eu
          unset LD_LIBRARY_PATH || true

          cp ${./phase2-qemu-fault-manifest-bindings.h} phase2-qemu-fault-manifest-bindings.h
          cc -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-unused-parameter \
            -shared -fPIC \
            -I${qemuPackage}/include/qemu \
            -I${qemuPackage}/include \
            -I"$PWD" \
            -I${pkgs.glib.dev}/include/glib-2.0 \
            -I${pkgs.glib.dev}/lib/glib-2.0/include \
            ${./_qemu-determinism-fixes-plugin.c} \
            -o determinism-fixes-plugin.so

          vmlinuz=""
          for image in ${kernel}/boot/vmlinuz-*; do
            vmlinuz="$image"
            break
          done
          test -f "$vmlinuz"

          mkdir -p "$out"
          ${pkgs.python3}/bin/python3 ${./_qemu-determinism-fixes.py} \
            --qemu-x86 ${qemuPackage}/bin/qemu-system-x86_64 \
            --qemu-aarch64 ${qemuPackage}/bin/qemu-system-aarch64 \
            --kernel "$vmlinuz" \
            --initrd ${initramfs}/initrd.img \
            --aarch64-elf ${aarch64Guest}/aarch64-guest.elf \
            --plugin "$PWD/determinism-fixes-plugin.so" \
            --result-out "$out/result" \
            --attr-path ${lib.escapeShellArg attrPath}

          grep -Fxq PASS "$out/result"
        '';
      }
    ];

    meta = {
      description = "Live verification of all five M3 QEMU determinism fixes under -accel sim";
    };
  }
