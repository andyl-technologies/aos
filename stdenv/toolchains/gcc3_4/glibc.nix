# stdenv/toolchains/gcc3_4/glibc.nix — glibc 2.3.4 (RHEL 4)
#
# First tier glibc, built with GCC 3.4.6 + binutils 2.15 + linux 2.6.9 headers.
# All i686-linux. The CC command pins binutils as well as --with-binutils:
# configure restores cached CC after probing the latter option.
#
{
  prev,
  buildPlatform,
  hostPlatform,
  this,
  ...
}: let
  fetchSrc = import ../../fetch-src.nix {system = buildPlatform.system;};
  unpack = import ../lib/unpack.nix;
  src = fetchSrc {
    url = "https://mirrors.kernel.org/gnu/glibc/glibc-2.3.4.tar.bz2";
    hash = "sha256-u/hqgZMsFNO7nMOEICRj4xlxsBAeBoMBN1NL1Hgqcys=";
  };

  linuxpthreads = fetchSrc {
    url = "https://mirrors.kernel.org/gnu/glibc/glibc-linuxthreads-2.3.4.tar.bz2";
    hash = "sha256-HDEsnJ8z1c32YirzkOVpjpL5UOQRt3lQJKqwieAkmng=";
  };
in
  builtins.derivation {
    name = "glibc-2.3.4";
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
        set -eu
        export PATH="${prev.coreutils}/bin:${this.gcc}/bin:${this.binutils}/bin:${prev.gnumake}/bin:${prev.sed}/bin:${prev.grep}/bin:${prev.gawk}/bin:${prev.findutils}/bin:${prev.tar}/bin:${prev.gzip}/bin:${prev.bzip2}/bin:${prev.diffutils}/bin:${prev.patch}/bin:${prev.bash}/bin"
        export CONFIG_SHELL="${prev.bash}/bin/bash"

        # Copy source to writable location and add linuxthreads
        ${unpack {
          src = src;
          dest = "$TMPDIR/glibc-2.3.4";
        }}
        chmod -R u+w "$TMPDIR/glibc-2.3.4"

        # glibc 2.3.4 needs linuxthreads extracted into the source tree
        bzip2 -dc ${linuxpthreads} | (cd "$TMPDIR/glibc-2.3.4" && tar xf -)

        # Include linuxthreads helpers in the source interpreter pass.
        chmod -R u+w "$TMPDIR/glibc-2.3.4"
        AOS_RUNTIME_SHELL="$CONFIG_SHELL" \
          "$CONFIG_SHELL" ${../../runtime-scripts.sh} "$TMPDIR/glibc-2.3.4"

        SRC="$TMPDIR/glibc-2.3.4"

        # glibc 2.3.4 configure hardcodes /bin/pwd which doesn't exist in sandbox
        sed -i 's|/bin/pwd|pwd|g' "$SRC/configure"

        # vm86 is versioned, so glibc only generates its object rule for a
        # shared build. The static bootstrap must not retain the stale routine.
        sed -i '/^sysdep_routines/s/ vm86//' \
          "$SRC/sysdeps/unix/sysv/linux/i386/Makefile"
        patch -d "$SRC" -p1 < ${./glibc-static-test-modules.patch}
        patch -d "$SRC" -p1 < ${./patches/glibc-2.3.4-no-fixed-vsyscall.patch}

        # Out-of-tree build required by glibc
        mkdir -p "$TMPDIR/build"
        cd "$TMPDIR/build"

        CC="${this.gcc}/bin/gcc -B${this.binutils}/bin/" \
        AR="${this.binutils}/bin/ar" \
        RANLIB="${this.binutils}/bin/ranlib" \
        CFLAGS="-O2 -I${prev.glibc}/include" \
        "$CONFIG_SHELL" "$SRC/configure" \
          --prefix="$out" \
          --with-binutils=${this.binutils}/bin \
          --build=${buildPlatform.config} \
          --host=${hostPlatform.config} \
          --with-headers="${this.linuxHeaders}/include" \
          --disable-shared \
          --disable-profile \
          --disable-nscd \
          --enable-static-nss \
          --enable-add-ons=nptl \
          --enable-kernel=2.6.0 \
          --without-gd \
          --without-selinux \
          libc_cv_forced_unwind=yes \
          libc_cv_c_cleanup=yes

        make SHELL="${prev.bash}/bin/bash" -j"$NIX_BUILD_CORES"
        make SHELL="${prev.bash}/bin/bash" install

        test -f "$out/lib/libnss_files.a" || {
          echo "FATAL: static NSS archive not installed" >&2
          exit 1
        }
        "${this.binutils}/bin/nm" "$out/lib/libnss_files.a" | \
          grep -Eq ' [Tt] _nss_files_getpwnam_r$' || {
          echo "FATAL: static NSS implementations missing from libnss_files.a" >&2
          exit 1
        }

        # Copy linux headers into glibc output for downstream use
        cp -r "${this.linuxHeaders}/include/linux" "$out/include/" 2>/dev/null || true
        cp -r "${this.linuxHeaders}/include/asm" "$out/include/" 2>/dev/null || true
        cp -r "${this.linuxHeaders}/include/asm-generic" "$out/include/" 2>/dev/null || true

        echo "glibc 2.3.4 installed to $out"
      ''
    ];
  }
  // {
    meta = {
      description = "GNU C Library, version 2.3.4";
      homepage = "https://www.gnu.org/software/libc/";
      license = "LGPL-2.1-or-later";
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
