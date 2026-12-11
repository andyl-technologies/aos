# stdenv/toolchains/gcc8_cross/binutils.nix — Phase 6a
#
# Native target-arch binutils 2.30, cross-compiled from x86_64.
#
{
  prev,
  crossGccStage2,
  crossBinutils,
  crossGlibc,
  buildPlatform,
  hostPlatform,
  cc ? "${crossGccStage2}/bin/${hostPlatform.config}-gcc",
  cxx ? "${crossGccStage2}/bin/${hostPlatform.config}-g++",
  ...
}: let
  fetchSrc = import ../../fetch-src.nix {system = buildPlatform.system;};
  unpack = import ../lib/unpack.nix;
  src = fetchSrc {
    url = "https://mirrors.kernel.org/gnu/binutils/binutils-2.30.tar.xz";
    hash = "sha256-bka4rq4vcno28L2VBeQFdopyIY8XlvDQl1fUUgmHGuY=";
  };
in
  builtins.derivation {
    name = "binutils-2.30";
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
        set -eu
        export AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true
        export MAKEINFO="${prev.texinfo}/bin/makeinfo"
        export PATH="${prev.coreutils}/bin:${crossGccStage2}/bin:${crossBinutils}/bin:${prev.gcc}/bin:${prev.binutils}/bin:${prev.gnumake}/bin:${prev.sed}/bin:${prev.grep}/bin:${prev.gawk}/bin:${prev.findutils}/bin:${prev.tar}/bin:${prev.gzip}/bin:${prev.xz}/bin:${prev.diffutils}/bin:${prev.patch}/bin:${prev.bash}/bin:${prev.m4}/bin:${prev.flex}/bin:${prev.bison}/bin:${prev.texinfo}/bin"
        export CONFIG_SHELL="${prev.bash}/bin/bash"

        ${unpack {
          src = src;
          dest = "$TMPDIR/src";
        }}
        chmod -R u+w "$TMPDIR/src"

        # Pin source helpers that configure or make can execute directly.
        AOS_RUNTIME_SHELL="${prev.bash}/bin/bash" \
          "${prev.bash}/bin/bash" ${../../runtime-scripts.sh} "$TMPDIR/src"

        # Touch all files first, then touch generated .c/.h to prevent regeneration
        find "$TMPDIR/src" -type f -exec touch {} + 2>/dev/null || true
        sleep 1
        find "$TMPDIR/src" -type f \( -name '*.c' -o -name '*.h' \) -exec touch {} + 2>/dev/null || true
        sleep 1
        find "$TMPDIR/src" \( -name 'configure' -o -name 'Makefile.in' -o -name 'aclocal.m4' -o -name 'config.h.in' \) -exec touch {} + 2>/dev/null || true

        mkdir -p "$TMPDIR/build"
        cd "$TMPDIR/build"

        ${import ../lib/static-build-compiler.nix {tools = prev;}}

        CC="${cc}" \
        CXX="${cxx}" \
        AR="${crossBinutils}/bin/${hostPlatform.config}-ar" \
        RANLIB="${crossBinutils}/bin/${hostPlatform.config}-ranlib" \
        CFLAGS="-O2 -isystem ${crossGlibc}/include" \
        CXXFLAGS="-O2 -isystem ${crossGlibc}/include" \
        LDFLAGS="-L${crossGlibc}/lib -static" \
        "${prev.bash}/bin/bash" "$TMPDIR/src/configure" \
          --prefix="$out" \
          --build=${buildPlatform.config} \
          --host=${hostPlatform.config} \
          --target=${hostPlatform.config} \
          --disable-shared --disable-nls \
          --disable-werror \
          --disable-gdb --disable-gdbserver --disable-libdecnumber --disable-readline --disable-sim \
          --with-sysroot=/ \
          --program-transform-name=

        make SHELL="${prev.bash}/bin/bash" -j"$NIX_BUILD_CORES" MAKEINFO="${prev.texinfo}/bin/makeinfo"
        make SHELL="${prev.bash}/bin/bash" install MAKEINFO="${prev.texinfo}/bin/makeinfo"

        echo "Native binutils 2.30 (${hostPlatform.config}) installed to $out"
      ''
    ];
  }
