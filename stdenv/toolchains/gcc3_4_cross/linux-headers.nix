# stdenv/toolchains/gcc3_4_cross/linux-headers.nix — Phase 3
#
# Linux 2.6.9 headers for x86_64 target.
#
{
  prev,
  buildPlatform,
  hostPlatform,
  ...
}: let
  fetchSrc = import ../../fetch-src.nix {system = buildPlatform.system;};
  src = fetchSrc {
    url = "https://cdn.kernel.org/pub/linux/kernel/v2.6/linux-2.6.9.tar.bz2";
    hash = "sha256-9dumNm6H6RI00bAGnP6mVbCkyzfql/iZIm8WmY5qufE=";
  };

  # Linux 2.6.9 uses include/asm-<arch> directory names
  asmDirMap = {
    x86_64 = "asm-x86_64";
    i686 = "asm-i386";
    aarch64 = "asm-arm64";
  };
  asmDir =
    asmDirMap.${hostPlatform.constraints.cpu}
    or (throw "unsupported CPU for linux-headers: ${hostPlatform.constraints.cpu}");
in
  builtins.derivation {
    name = "linux-headers-2.6.9";
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
        set -eu
        export PATH="${prev.coreutils}/bin:${prev.tar}/bin:${prev.bzip2}/bin:${prev.bash}/bin"

        mkdir -p "$out/include"
        bzip2 -dc ${src} | (cd "$TMPDIR" && tar xf -)
        cp -r "$TMPDIR/linux-2.6.9/include/linux" "$out/include/"
        cp -r "$TMPDIR/linux-2.6.9/include/${asmDir}" "$out/include/asm"
        cp -r "$TMPDIR/linux-2.6.9/include/asm-generic" "$out/include/"
        chmod -R u+w "$out/include"

        # Architecture-independent version header
        printf '#define UTS_RELEASE "2.6.9"\n#define LINUX_VERSION_CODE 132617\n#define KERNEL_VERSION(a,b,c) (((a) << 16) + ((b) << 8) + (c))\n' \
          > "$out/include/linux/version.h"

        echo "Linux 2.6.9 headers (${hostPlatform.constraints.cpu}) installed to $out"
      ''
    ];
  }
