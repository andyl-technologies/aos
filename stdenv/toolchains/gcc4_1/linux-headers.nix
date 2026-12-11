# stdenv/toolchains/gcc4_1/linux-headers.nix — Linux 2.6.18 headers (RHEL 5)
#
# Kernel headers installed via headers_install. Required by glibc 2.5.
#
{
  prev,
  gcc,
  binutils,
  buildPlatform,
  hostPlatform,
}: let
  fetchSrc = import ../../fetch-src.nix {system = buildPlatform.system;};
  unpack = import ../lib/unpack.nix;
  src = fetchSrc {
    url = "https://cdn.kernel.org/pub/linux/kernel/v2.6/linux-2.6.18.tar.bz2";
    hash = "sha256-yVKA/2xdKhd4j3zFgtI66Kmnuj8gLsbkI46q3858Fj0=";
  };

  # Linux 2.6.18 uses asm-<arch> directory names (pre-2.6.24 unification)
  asmDirMap = {
    x86_64 = "asm-x86_64";
    i686 = "asm-i386";
  };
  asmDir =
    asmDirMap.${hostPlatform.constraints.cpu}
    or (throw "unsupported CPU for linux headers: ${hostPlatform.constraints.cpu}");

  # Pre-2.6.24 kernel ARCH values
  archMap = {
    x86_64 = "x86_64";
    i686 = "i386";
  };
  linuxArch =
    archMap.${hostPlatform.constraints.cpu}
    or (throw "unsupported CPU for linux ARCH: ${hostPlatform.constraints.cpu}");
in
  builtins.derivation {
    name = "linux-headers-2.6.18";
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
        set -eu
        export PATH="${prev.coreutils}/bin:${gcc}/bin:${binutils}/bin:${prev.gnumake}/bin:${prev.sed}/bin:${prev.grep}/bin:${prev.gawk}/bin:${prev.findutils}/bin:${prev.tar}/bin:${prev.gzip}/bin:${prev.bzip2}/bin:${prev.diffutils}/bin:${prev.bash}/bin:${prev.patch}/bin"

        cd "$TMPDIR"
        ${unpack {
          src = src;
          dest = "linux-2.6.18";
        }}
        cd linux-2.6.18
        chmod -R u+w .

        # Pin source helpers that configure or make can execute directly.
        AOS_RUNTIME_SHELL="${prev.bash}/bin/bash" \
          "${prev.bash}/bin/bash" ${../../runtime-scripts.sh} .

        # Linux 2.6.18 headers_install requires unifdef which isn't available.
        # Manually install headers (same approach as gcc3_4 tier).
        mkdir -p "$out/include"
        cp -r include/linux "$out/include/"
        cp -r include/${asmDir} "$out/include/asm"
        cp -r include/asm-generic "$out/include/"

        # Create version.h
        make SHELL="${prev.bash}/bin/bash" ARCH=${linuxArch} include/linux/version.h 2>/dev/null || true
        if ! test -f include/linux/version.h; then
          printf '#define UTS_RELEASE "2.6.18"\n#define LINUX_VERSION_CODE 132626\n#define KERNEL_VERSION(a,b,c) (((a) << 16) + ((b) << 8) + (c))\n' > include/linux/version.h
        fi
        cp include/linux/version.h "$out/include/linux/"

        echo "Linux 2.6.18 headers installed to $out"
      ''
    ];
  }
  // {
    meta = {
      build = {
        os = "linux";
        cpu = [
          "x86_64"
          "i686"
        ];
      };
      execute = {
        os = "linux";
        cpu = [
          "x86_64"
          "i686"
        ];
      };
    };
  }
