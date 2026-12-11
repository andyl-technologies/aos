# stdenv/toolchains/gcc3_4_cross/cross-gcc-stage2.nix — Phase 5
#
# Cross GCC 3.4.6 stage 2: runs on i686, targets x86_64, with glibc.
# Full C cross-compiler with libc support for building POSIX tools.
#
{
  prev,
  crossBinutils,
  crossGlibc,
  linuxHeaders,
  buildPlatform,
  hostPlatform,
  ...
}: let
  fetchSrc = import ../../fetch-src.nix {system = buildPlatform.system;};
  unpack = import ../lib/unpack.nix;
  src = fetchSrc {
    url = "https://mirrors.kernel.org/gnu/gcc/gcc-3.4.6/gcc-3.4.6.tar.bz2";
    hash = "sha256-d5GmAYeLdlZpAiuLNAn7ozzHL545NA/sivbQ5vct7Dk=";
  };
in
  builtins.derivation {
    name = "cross-gcc-stage2-3.4.6";
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
        set -eu
        export PATH="${prev.coreutils}/bin:${prev.gcc}/bin:${prev.binutils}/bin:${crossBinutils}/bin:${prev.gnumake}/bin:${prev.sed}/bin:${prev.grep}/bin:${prev.gawk}/bin:${prev.findutils}/bin:${prev.tar}/bin:${prev.gzip}/bin:${prev.bzip2}/bin:${prev.diffutils}/bin:${prev.patch}/bin:${prev.bash}/bin"
        export CONFIG_SHELL="${prev.bash}/bin/bash"

        ${unpack {
          src = src;
          dest = "$TMPDIR/src";
        }}
        chmod -R u+w "$TMPDIR/src"

        # Pin source helpers that configure or make can execute directly.
        AOS_RUNTIME_SHELL="${prev.bash}/bin/bash" \
          "${prev.bash}/bin/bash" ${../../runtime-scripts.sh} "$TMPDIR/src"

        # Pre-generated yacc/lex files must be newer than sources
        touch "$TMPDIR/src/gcc/gengtype-yacc.c" \
              "$TMPDIR/src/gcc/gengtype-yacc.h" \
              "$TMPDIR/src/gcc/gengtype-lex.c" \
              "$TMPDIR/src/gcc/c-parse.c" \
              "$TMPDIR/src/gcc/c-parse.h" \
              "$TMPDIR/src/gcc/tradcif.c"

        # Patch out hardcoded /usr/include — use crossGlibc headers instead
        sed -i \
          "s|native_system_header_dir=/usr/include|native_system_header_dir=${crossGlibc}/include|g" \
          "$TMPDIR/src/gcc/configure"

        # Set up target sys-include with glibc + linux headers
        mkdir -p "$out/${hostPlatform.config}/sys-include"
        for item in "${crossGlibc}/include"/*; do
          ln -sf "$item" "$out/${hostPlatform.config}/sys-include/"
        done
        ln -sf "$out/${hostPlatform.config}/sys-include" "$out/${hostPlatform.config}/include"

        mkdir -p "$TMPDIR/build"
        cd "$TMPDIR/build"

        CC="${prev.gcc}/bin/gcc" \
        CFLAGS="-O2 -static -DSSIZE_MAX=0x7fffffff" \
        LDFLAGS="-static" \
        "${prev.bash}/bin/bash" "$TMPDIR/src/configure" \
          --prefix="$out" \
          --build=${buildPlatform.config} \
          --host=${buildPlatform.config} \
          --target=${hostPlatform.config} \
          --enable-languages=c \
          --enable-tls \
          --disable-shared --disable-nls --disable-threads \
          --disable-multilib --disable-bootstrap \
          --disable-libssp --disable-libgomp --disable-libmudflap \
          --program-transform-name=

        # Patch SYSTEM_HEADER_DIR
        make SHELL="${prev.bash}/bin/bash" configure-gcc
        sed -i \
          "s|^SYSTEM_HEADER_DIR.*|SYSTEM_HEADER_DIR = ${crossGlibc}/include|" \
          gcc/Makefile

        # Copy pre-generated parser files to build dir — VPATH doesn't
        # find them in out-of-tree builds when yacc/bison is missing
        cp "$TMPDIR/src/gcc/c-parse.c" "$TMPDIR/build/gcc/"
        cp "$TMPDIR/src/gcc/c-parse.h" "$TMPDIR/build/gcc/"
        cp "$TMPDIR/src/gcc/tradcif.c" "$TMPDIR/build/gcc/"
        cp "$TMPDIR/src/gcc/gengtype-yacc.c" "$TMPDIR/build/gcc/"
        cp "$TMPDIR/src/gcc/gengtype-yacc.h" "$TMPDIR/build/gcc/"
        cp "$TMPDIR/src/gcc/gengtype-lex.c" "$TMPDIR/build/gcc/"

        # Create $prefix/$target/bin/ with cross-tool symlinks so xgcc
        # can find the x86_64 assembler/linker when building CRT files
        mkdir -p "$out/${hostPlatform.config}/bin"
        for tool in as ld ar ranlib nm objcopy objdump strip; do
          ln -sf ${crossBinutils}/bin/${hostPlatform.config}-$tool \
            "$out/${hostPlatform.config}/bin/$tool" 2>/dev/null || true
        done

        make SHELL="${prev.bash}/bin/bash" -j"$NIX_BUILD_CORES" all-gcc \
          BOOT_CFLAGS="-O2 -static" \
          CFLAGS_FOR_TARGET="-O2 -I${crossGlibc}/include" \
          LDFLAGS_FOR_TARGET="-L${crossGlibc}/lib -static"

        make SHELL="${prev.bash}/bin/bash" install-gcc

        # GCC's install for cross builds doesn't create $target-gcc when
        # gcc-cross exists — create the expected symlink
        test -f "$out/bin/gcc" && test ! -f "$out/bin/${hostPlatform.config}-gcc" && \
          ln -sf gcc "$out/bin/${hostPlatform.config}-gcc"

        # Create empty libgcc_eh.a and re-index libgcc.a
        "${prev.binutils}/bin/ar" crs "$out/lib/gcc/${hostPlatform.config}/3.4.6/libgcc_eh.a"
        "${crossBinutils}/bin/${hostPlatform.config}-ranlib" \
          "$out/lib/gcc/${hostPlatform.config}/3.4.6/libgcc.a" 2>/dev/null || true

        # Symlink glibc CRT and libraries into GCC's library directories.
        # GCC looks for crt1.o/crti.o/crtn.o in its own lib dir and $prefix/$target/lib/.
        GCCLIB="$out/lib/gcc/${hostPlatform.config}/3.4.6"
        TARGLIB="$out/${hostPlatform.config}/lib"
        mkdir -p "$GCCLIB" "$TARGLIB"
        for f in "${crossGlibc}/lib/"*.o "${crossGlibc}/lib/"*.a; do
          test -f "$f" && ln -sf "$f" "$GCCLIB/" && ln -sf "$f" "$TARGLIB/"
        done

        echo "Cross GCC stage 2 (${buildPlatform.config} → ${hostPlatform.config}) installed to $out"
      ''
    ];
  }
