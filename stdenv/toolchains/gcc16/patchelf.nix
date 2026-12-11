# stdenv/toolchains/gcc16/patchelf.nix — patchelf 0.18.0
#
# Utility for modifying ELF executables, built with THIS tier's GCC 16.2.0.
# Needed in the stdenv so all packages can patch interpreters and RPATHs.
#
{
  prev,
  gcc,
  binutils,
  glibc,
  buildPlatform,
  hostPlatform,
}: let
  fetchSrc = import ../../fetch-src.nix {system = buildPlatform.system;};
  unpack = import ../lib/unpack.nix;
  src = fetchSrc {
    url = "https://github.com/NixOS/patchelf/releases/download/0.18.0/patchelf-0.18.0.tar.bz2";
    hash = "sha256-GVKyp4K6V2J5whHulC40F0j9tEmX9wTdU970bNBVRws=";
  };
in
  builtins.derivation {
    name = "patchelf-0.18.0";
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
        set -eu
        export PATH="${prev.coreutils}/bin:${gcc}/bin:${binutils}/bin:${prev.gnumake}/bin:${prev.sed}/bin:${prev.grep}/bin:${prev.gawk}/bin:${prev.findutils}/bin:${prev.tar}/bin:${prev.gzip}/bin:${prev.bzip2}/bin:${prev.diffutils}/bin:${prev.bash}/bin:${prev.patch}/bin"
        export CONFIG_SHELL="${prev.bash}/bin/bash"

        cd "$TMPDIR"
        ${unpack {
          src = src;
          dest = "patchelf-0.18.0";
        }}
        cd patchelf-0.18.0
        chmod -R u+w .

        # Pin source helpers that configure or make can execute directly.
        AOS_RUNTIME_SHELL="${prev.bash}/bin/bash" \
          "${prev.bash}/bin/bash" ${../../runtime-scripts.sh} .

        export LIBRARY_PATH="${glibc}/lib"
        # No -isystem ${glibc.dev}/include here: the wrapped gcc already provides
        # glibc headers via -idirafter (see toolchains/gcc16/default.nix:50).
        # Using -isystem places glibc's stdlib.h *before* the C++ stdlib dir,
        # which breaks #include_next <stdlib.h> in <cstdlib> once gccRaw's
        # specs file no longer has a live -idirafter fallback.
        CC="${gcc}/bin/gcc" \
        CXX="${gcc}/bin/g++" \
        CFLAGS="-O2" \
        CXXFLAGS="-O2" \
        LDFLAGS="-L${glibc.static}/lib -L${glibc}/lib -static -no-pie" \
        "${prev.bash}/bin/bash" ./configure \
          --prefix="$out" \
          --build=${buildPlatform.config} --host=${hostPlatform.config}

        make SHELL="${prev.bash}/bin/bash" -j"$NIX_BUILD_CORES"
        make SHELL="${prev.bash}/bin/bash" install

        echo "patchelf 0.18.0 installed to $out"
      ''
    ];
  }
  // {
    meta = {
      description = "Utility for modifying ELF executables and libraries";
      homepage = "https://github.com/NixOS/patchelf";
      license = "GPL-3.0-or-later";
      build = {
        os = "linux";
      };
      execute = {
        os = "linux";
      };
    };
  }
