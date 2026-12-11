# stdenv/toolchains/gcc14/gcc.nix - GCC 14.3.0 stage1 (RHEL 10)
#
# Stage1 is built by GCC 11.5.0 from the previous tier. It is consumed only
# inside the gcc14 tier to build binutils, linux headers, glibc, and the final
# bootstrapped GCC.
{
  prev,
  buildPlatform,
  hostPlatform,
  targetPlatform,
}: let
  fetchSrc = import ../../fetch-src.nix {system = buildPlatform.system;};
  gccSrc = fetchSrc {
    url = "https://mirrors.kernel.org/gnu/gcc/gcc-14.3.0/gcc-14.3.0.tar.xz";
    hash = "sha256-4Nx3KXYlYxrI5Q+pL//v6Jmk63AlktpcMu8E4ik6yjo=";
  };

  gmpSrc = fetchSrc {
    url = "https://mirrors.kernel.org/gnu/gmp/gmp-6.3.0.tar.xz";
    hash = "sha256-o8K4AgG4nmhhb0rTC8Zq7kknw85Q4zkpyoGdXENTiJg=";
  };

  mpfrSrc = fetchSrc {
    url = "https://mirrors.kernel.org/gnu/mpfr/mpfr-4.2.1.tar.xz";
    hash = "sha256-J3gHNTpnJpeJlpRa8T5Sgp46vXqaW3+yeTiU4Y8fy7I=";
  };

  mpcSrc = fetchSrc {
    url = "https://mirrors.kernel.org/gnu/mpc/mpc-1.3.1.tar.gz";
    hash = "sha256-q2QkkvXPiCt0qgy3MM1BCoHtzb7IlRg86TDnBsHHWbg=";
  };

  islSrc = fetchSrc {
    url = "https://downloads.sourceforge.net/project/libisl/isl-0.26.tar.xz";
    hash = "sha256-oLXLBtJPn6nne1X6u+mjyUozYZA0XCVV+ZFbs46XZQQ=";
  };

  mkGcc = import ../lib/mk-gcc.nix {
    inherit
      prev
      buildPlatform
      hostPlatform
      targetPlatform
      ;
  };
in
  mkGcc {
    version = "14.3.0";
    src = gccSrc;
    inTreeDeps = [
      {
        name = "gmp";
        src = gmpSrc;
      }
      {
        name = "mpfr";
        src = mpfrSrc;
      }
      {
        name = "mpc";
        src = mpcSrc;
      }
      {
        name = "isl";
        src = islSrc;
      }
    ];
    extraPathDeps = [
      prev.m4
      prev.flex
      prev.bison
      prev.autoconf
      prev.automake
      prev.texinfo
      prev.help2man
    ];
    preConfigure = ''
      # Set up target sysroot so xgcc can find glibc, linux headers, and libs.
      mkdir -p "$TMPDIR/sysroot/usr/include"
      ln -sf ${prev.glibc}/include/* "$TMPDIR/sysroot/usr/include/"
      for d in ${prev.linuxHeaders}/*; do
        bn=$(basename "$d")
        rm -f "$TMPDIR/sysroot/usr/include/$bn"
        ln -sf "$d" "$TMPDIR/sysroot/usr/include/$bn"
      done
      ln -sf ${prev.glibc}/lib "$TMPDIR/sysroot/usr/lib"
      ln -sf ${prev.glibc}/lib "$TMPDIR/sysroot/lib"
    '';
    configureEnv = [
      ''CC="${prev.gcc}/bin/gcc"''
      ''CXX="${prev.gcc}/bin/g++"''
      ''CFLAGS="-O2 -static -isystem ${prev.glibc}/include"''
      ''CXXFLAGS="-O2 -static -isystem ${prev.glibc}/include"''
      ''LDFLAGS="-L${prev.glibc}/lib -static"''
    ];
    configureFlags = [
      "--enable-languages=c,c++"
      "--disable-shared"
      "--disable-nls"
      "--enable-threads=posix"
      "--disable-multilib"
      "--disable-bootstrap"
      "--disable-libsanitizer"
      "--disable-libvtv"
      "--enable-default-pie"
      "--enable-default-ssp"
      ''--with-native-system-header-dir="/usr/include"''
      ''--with-build-sysroot="$TMPDIR/sysroot"''
      "--program-transform-name="
    ];
    buildCommands = ''
      make SHELL="$CONFIG_SHELL" -j"$NIX_BUILD_CORES" all-gcc \
        AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true MAKEINFO=true \
        BOOT_CFLAGS="-O2 -static" \
        CFLAGS_FOR_TARGET="-O2" \
        LDFLAGS_FOR_TARGET="-static"

      # GCC 14 fixincludes does not always generate include-fixed/limits.h.
      mkdir -p "$TMPDIR/build/gcc/include-fixed"
      cat > "$TMPDIR/build/gcc/include-fixed/limits.h" <<'LIMITS_EOF'
      /* Generated for GCC 14 bootstrap - chains to system limits.h.
       *
       * Do not guard this with _GCC_LIMITS_H_: gcc's main limits.h defines
       * that macro before including syslimits.h, which would skip the
       * #include_next below and leave MB_LEN_MAX at gcc's fallback value.
       */
      #ifndef _GCC_BOOTSTRAP_INCLUDE_FIXED_LIMITS_H_
      #define _GCC_BOOTSTRAP_INCLUDE_FIXED_LIMITS_H_
      #include_next <limits.h>
      #endif
      LIMITS_EOF

      make SHELL="$CONFIG_SHELL" -j"$NIX_BUILD_CORES" all-target-libgcc \
        AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true MAKEINFO=true \
        CFLAGS_FOR_TARGET="-O2 -fPIC" \
        LDFLAGS_FOR_TARGET="-static"
      make SHELL="$CONFIG_SHELL" -j"$NIX_BUILD_CORES" all-target-libstdc++-v3 \
        AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true MAKEINFO=true \
        CFLAGS_FOR_TARGET="-O2 -fPIC" \
        CXXFLAGS_FOR_TARGET="-O2 -fPIC" \
        LDFLAGS_FOR_TARGET="-static"
      make SHELL="$CONFIG_SHELL" -j"$NIX_BUILD_CORES" all-target-libatomic \
        AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true MAKEINFO=true \
        CFLAGS_FOR_TARGET="-O2 -fPIC" \
        LDFLAGS_FOR_TARGET="-static"
    '';
    installCommands = ''
      make SHELL="$CONFIG_SHELL" install-gcc \
        AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true MAKEINFO=true
      make SHELL="$CONFIG_SHELL" install-target-libgcc \
        AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true MAKEINFO=true
      make SHELL="$CONFIG_SHELL" install-target-libstdc++-v3 \
        AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true MAKEINFO=true
      make SHELL="$CONFIG_SHELL" install-target-libatomic \
        AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true MAKEINFO=true
    '';
    postInstall = ''
      # Symlink binutils tools so gcc can find as/ld.
      mkdir -p "$out/${targetPlatform.config}/bin"
      for tool in as ld ar ranlib nm objcopy objdump strip; do
        ln -sf ${prev.binutils}/bin/$tool "$out/${targetPlatform.config}/bin/$tool" 2>/dev/null || true
        ln -sf ${prev.binutils}/bin/$tool "$out/bin/$tool" 2>/dev/null || true
      done

      # Copy startfiles/static libc pieces from prev.glibc so the raw stage can
      # link without retaining symlink references in the files themselves.
      SPEC_DIR="$out/lib/gcc/${targetPlatform.config}/14.3.0"
      for f in ${prev.glibc}/lib/crt*.o ${prev.glibc}/lib/Scrt1.o ${prev.glibc}/lib/rcrt1.o ${prev.glibc}/lib/gcrt1.o; do
        bn="$(basename "$f")"
        install -m 644 "$f" "$SPEC_DIR/$bn" 2>/dev/null || true
      done
      install -m 644 ${prev.glibc}/lib/libc.a "$SPEC_DIR/libc.a" 2>/dev/null || true
      install -m 644 ${prev.glibc}/lib/libm.a "$SPEC_DIR/libm.a" 2>/dev/null || true
      install -m 644 ${prev.glibc}/lib/libpthread.a "$SPEC_DIR/libpthread.a" 2>/dev/null || true

      "$out/bin/gcc" -dumpspecs > "$SPEC_DIR/specs"
      ${prev.sed}/bin/sed -i '/^\*cpp:$/{n; s|^|-idirafter ${prev.glibc}/include -idirafter ${prev.linuxHeaders} |}' \
        "$SPEC_DIR/specs" 2>/dev/null || true
      _hash_prev_glibc=$(echo "${prev.glibc}" | ${prev.sed}/bin/sed -n 's|^/nix/store/\([a-z0-9]\{32\}\)-.*|\1|p')
      _hash_prev_headers=$(echo "${prev.linuxHeaders}" | ${prev.sed}/bin/sed -n 's|^/nix/store/\([a-z0-9]\{32\}\)-.*|\1|p')
      ${prev.sed}/bin/sed -i \
        -e "s|$_hash_prev_glibc|eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee|g" \
        -e "s|$_hash_prev_headers|eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee|g" \
        "$SPEC_DIR/specs"

      echo "/* Stub: redirect -lgcc_s to static libgcc */" > "$SPEC_DIR/libgcc_s.so"
      echo "INPUT(-lgcc)" >> "$SPEC_DIR/libgcc_s.so"
      echo "/* Stub: redirect -lgcc_s to static libgcc */" > "$SPEC_DIR/libgcc_s.a"
      echo "INPUT(-lgcc)" >> "$SPEC_DIR/libgcc_s.a"
    '';
    finalMessage = "GCC 14.3.0 installed to $out";
    meta = {
      description = "GNU Compiler Collection 14.3.0 - stage1 compiler with PIE+SSP";
      homepage = "https://gcc.gnu.org/";
      license = "GPL-3.0-or-later";
      build = {
        os = "linux";
        cpu = [
          "x86_64"
          "aarch64"
        ];
      };
      execute = {
        os = "linux";
        cpu = [
          "x86_64"
          "aarch64"
        ];
      };
      target = {
        os = "linux";
        cpu = [
          "x86_64"
          "aarch64"
        ];
      };
    };
  }
