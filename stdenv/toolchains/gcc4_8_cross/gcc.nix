# stdenv/toolchains/gcc4_8_cross/gcc.nix — Phase 6b
#
# Native target-arch GCC 4.8.5 via Canadian cross.
# Build=x86_64, Host=target, Target=target.
# CC_FOR_BUILD = x86_64 native compiler (build-time generators)
# CC = x86_64→target cross-compiler (compiles GCC into target binary)
#
{
  prev,
  crossGccStage2,
  crossBinutils,
  crossGlibc,
  binutils,
  linuxHeaders,
  buildPlatform,
  hostPlatform,
  targetPlatform,
  ...
}: let
  fetchSrc = import ../../fetch-src.nix {system = buildPlatform.system;};
  unpack = import ../lib/unpack.nix;
  gccSrc = fetchSrc {
    url = "https://mirrors.kernel.org/gnu/gcc/gcc-4.8.5/gcc-4.8.5.tar.bz2";
    hash = "sha256-Ivsefg9opjzuYx2FsgRh0epr2hYvAwljUOOMjUJ+zyM=";
  };

  gmpSrc = fetchSrc {
    url = "https://mirrors.kernel.org/gnu/gmp/gmp-5.1.3.tar.bz2";
    hash = "sha256-dSB5UgtGkFMRcdD0Uy5A8IYAIV/u/t5wsk+r3G8asWA=";
  };

  mpfrSrc = fetchSrc {
    url = "https://mirrors.kernel.org/gnu/mpfr/mpfr-3.1.2.tar.bz2";
    hash = "sha256-ecc/YK8BCjClwnqVWh0tAboJW3JTfasOyq1X9ae7G2s=";
  };

  mpcSrc = fetchSrc {
    url = "https://mirrors.kernel.org/gnu/mpc/mpc-1.0.3.tar.gz";
    hash = "sha256-YX3sxuoJiJ+wjt4zCRegCxaAm424jCnDG/u0nL+I7MM=";
  };
in
  builtins.derivation {
    name = "gcc-4.8.5";
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
              set -eu
              export AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true MAKEINFO=true
              export PATH="${prev.coreutils}/bin:${crossGccStage2}/bin:${crossBinutils}/bin:${prev.gcc}/bin:${prev.binutils}/bin:${prev.gnumake}/bin:${prev.sed}/bin:${prev.grep}/bin:${prev.gawk}/bin:${prev.findutils}/bin:${prev.tar}/bin:${prev.gzip}/bin:${prev.bzip2}/bin:${prev.diffutils}/bin:${prev.patch}/bin:${prev.bash}/bin:${prev.m4}/bin:${prev.flex}/bin:${prev.bison}/bin:${prev.texinfo}/bin"
              export CONFIG_SHELL="${prev.bash}/bin/bash"

              ${unpack {
          src = gccSrc;
          dest = "$TMPDIR/gcc-4.8.5";
        }}
              chmod -R u+w "$TMPDIR/gcc-4.8.5"

              # In-tree GMP, MPFR, MPC
              ${unpack {
          src = gmpSrc;
          dest = "$TMPDIR/gcc-4.8.5/gmp";
        }}
              chmod -R u+w "$TMPDIR/gcc-4.8.5/gmp"
              ${unpack {
          src = mpfrSrc;
          dest = "$TMPDIR/gcc-4.8.5/mpfr";
        }}
              chmod -R u+w "$TMPDIR/gcc-4.8.5/mpfr"
              ${unpack {
          src = mpcSrc;
          dest = "$TMPDIR/gcc-4.8.5/mpc";
        }}
              chmod -R u+w "$TMPDIR/gcc-4.8.5/mpc"

              # Pin source helpers that configure or make can execute directly.
              AOS_RUNTIME_SHELL="${prev.bash}/bin/bash" \
                "${prev.bash}/bin/bash" ${../../runtime-scripts.sh} "$TMPDIR/gcc-4.8.5"

              SRC="$TMPDIR/gcc-4.8.5"
              cd "$SRC"

              find . -name configure -exec chmod +x {} + 2>/dev/null || true
              find . -name '*.sh' -exec chmod +x {} + 2>/dev/null || true
              chmod +x move-if-change mkinstalldirs install-sh missing depcomp ylwrap 2>/dev/null || true
              find . -type f -exec touch {} + 2>/dev/null || true
              sleep 1
              find . -type f \( -name '*.c' -o -name '*.h' \) -exec touch {} + 2>/dev/null || true
              sleep 1
              find . \( -name 'configure' -o -name 'Makefile.in' -o -name 'aclocal.m4' -o -name 'config.h.in' \) -exec touch {} + 2>/dev/null || true

              # Disable fixincludes
              ${prev.sed}/bin/sed -i \
                -e 's@\./fixinc\.sh@-c true@' \
                -e 's|then sleep 1; else exit 1; fi;|then sleep 1; else sleep 1; fi;|' \
                gcc/Makefile.in

              # Patch out hardcoded /usr/include
              ${prev.sed}/bin/sed -i \
                "s|native_system_header_dir=/usr/include|native_system_header_dir=${crossGlibc}/include|g" \
                gcc/configure

              # Set up target sys-include with glibc + linux headers
              mkdir -p "$out/${targetPlatform.config}/sys-include"
              for item in "${crossGlibc}/include"/*; do
                ln -sf "$item" "$out/${targetPlatform.config}/sys-include/"
              done
              # Copy linux headers
              cp -r ${linuxHeaders}/include/linux "$out/${targetPlatform.config}/sys-include/" 2>/dev/null || true
              cp -r ${linuxHeaders}/include/asm "$out/${targetPlatform.config}/sys-include/" 2>/dev/null || true
              cp -r ${linuxHeaders}/include/asm-generic "$out/${targetPlatform.config}/sys-include/" 2>/dev/null || true
              ln -sf "$out/${targetPlatform.config}/sys-include" "$out/${targetPlatform.config}/include"

              mkdir -p "$TMPDIR/build"
              cd "$TMPDIR/build"

              ${import ../lib/static-build-compiler.nix {tools = prev;}}

              # Canadian cross: build=x86_64, host=target, target=target
              CC="${crossGccStage2}/bin/${hostPlatform.config}-gcc" \
              CXX="${crossGccStage2}/bin/${hostPlatform.config}-g++" \
              AR="${crossBinutils}/bin/${hostPlatform.config}-ar" \
              RANLIB="${crossBinutils}/bin/${hostPlatform.config}-ranlib" \
              CFLAGS="-O2 -isystem ${crossGlibc}/include" \
              CXXFLAGS="-O2 -isystem ${crossGlibc}/include" \
              CFLAGS_FOR_BUILD="-O2 -isystem ${prev.glibc}/include" \
              CXXFLAGS_FOR_BUILD="-O2 -isystem ${prev.glibc}/include" \
              LDFLAGS="-L${crossGlibc}/lib -static" \
              LDFLAGS_FOR_BUILD="-L${prev.glibc}/lib -static" \
              "$SRC/configure" \
                --prefix="$out" \
                --build=${buildPlatform.config} \
                --host=${hostPlatform.config} \
                --target=${targetPlatform.config} \
                --enable-languages=c,c++ \
                --disable-shared --disable-nls --disable-threads \
                --disable-multilib --disable-bootstrap \
                --disable-libssp --disable-libgomp --disable-libmudflap \
                --disable-libsanitizer \
                --program-transform-name=

              # Patch SYSTEM_HEADER_DIR
              make SHELL="${prev.bash}/bin/bash" configure-gcc
              ${prev.sed}/bin/sed -i \
                "s|^SYSTEM_HEADER_DIR.*|SYSTEM_HEADER_DIR = ${crossGlibc}/include|" \
                gcc/Makefile

              # Canadian cross: xgcc is target-arch and can't run on x86_64 build machine,
              # so build only gcc (not target libraries like libgcc).
              make SHELL="${prev.bash}/bin/bash" -j"$NIX_BUILD_CORES" all-gcc \
                BOOT_CFLAGS="-O2" \
                CFLAGS_FOR_TARGET="-O2 -isystem ${crossGlibc}/include" \
                CXXFLAGS_FOR_TARGET="-O2 -isystem ${crossGlibc}/include" \
                LDFLAGS_FOR_TARGET="-L${crossGlibc}/lib -static"

              make SHELL="${prev.bash}/bin/bash" install-gcc

              test -f "$out/bin/gcc" && test ! -f "$out/bin/cc" && ln -sf gcc "$out/bin/cc"
              test -f "$out/bin/g++" && test ! -f "$out/bin/c++" && ln -sf g++ "$out/bin/c++"

              # Create syslimits.h — normally generated by fixincludes
              cat > "$out/lib/gcc/${targetPlatform.config}/4.8.5/include/syslimits.h" <<'SYSLIM'
        /* syslimits.h — wrapper to get the system limits.h */
        #ifndef _GCC_LIMITS_H_
        #include_next <limits.h>
        #endif
        SYSLIM

              # Retain the matching target runtime from the construction
              # compiler. These objects and C++ headers are part of the export.
              GCCLIB="$out/lib/gcc/${targetPlatform.config}/4.8.5"
              mkdir -p "$GCCLIB"
              for runtime in libgcc.a libgcc_eh.a crtbegin.o crtbeginS.o crtbeginT.o crtend.o crtendS.o; do
                cp "${crossGccStage2}/lib/gcc/${hostPlatform.config}/4.8.5/$runtime" "$GCCLIB/"
              done
              mkdir -p "$out/include/c++" "$out/lib"
              cp -R "${crossGccStage2}/include/c++/4.8.5" "$out/include/c++/"
              for library in libstdc++.a libsupc++.a; do
                runtime_library="$("${crossGccStage2}/bin/${hostPlatform.config}-g++" -print-file-name="$library")"
                case "$runtime_library" in
                  "${crossGccStage2}/"*) ;;
                  *) echo "FATAL: $library is outside the cross compiler output"; exit 1 ;;
                esac
                cp "$runtime_library" "$out/lib/"
              done

              # Symlink binutils tools so native gcc can find as/ld
              mkdir -p "$out/${targetPlatform.config}/bin"
              for tool in as ld ar ranlib nm objcopy objdump strip; do
                ln -sf ${binutils}/bin/$tool "$out/${targetPlatform.config}/bin/$tool" 2>/dev/null || true
                ln -sf ${binutils}/bin/$tool "$out/bin/$tool" 2>/dev/null || true
              done

              # Symlink glibc CRT files and libraries into GCC's lib directory
              for f in "${crossGlibc}/lib/"*.o "${crossGlibc}/lib/"*.a; do
                test -f "$f" && ln -sf "$f" "$GCCLIB/" && ln -sf "$f" "$out/lib/"
              done

              echo "Native GCC 4.8.5 (${hostPlatform.config}) installed to $out"
      ''
    ];
  }
