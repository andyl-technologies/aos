# stdenv/toolchains/gcc11/binutils.nix — binutils 2.35 (RHEL 9)
#
# Built with THIS tier's GCC 11.5.0 and the previous tier's glibc.
#
{
  prev,
  gcc,
  buildPlatform,
  hostPlatform,
  sourceScriptFilter ? (
    if hostPlatform.constraints.cpu == "x86_64"
    then null
    else prev.perl
  ),
}: let
  fetchSrc = import ../../fetch-src.nix {system = buildPlatform.system;};
  unpack = import ../lib/unpack.nix;
  scriptFilter = import ../lib/source-script-filter.nix {
    filter = sourceScriptFilter;
  };

  src = fetchSrc {
    url = "https://mirrors.kernel.org/gnu/binutils/binutils-2.35.tar.xz";
    hash = "sha256-GxFln7SeIOGNtGDURIXwlELIxW1d8WXelGHrCcgwL4U=";
  };
in
  builtins.derivation {
    name = "binutils-2.35";
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
        set -eu
        export AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true MAKEINFO=true
        export PATH="${prev.coreutils}/bin:${gcc}/bin:${prev.binutils}/bin:${prev.gnumake}/bin:${prev.sed}/bin:${prev.grep}/bin:${prev.gawk}/bin:${prev.findutils}/bin:${prev.tar}/bin:${prev.gzip}/bin:${prev.xz}/bin:${prev.diffutils}/bin:${prev.bash}/bin:${prev.patch}/bin:${prev.m4}/bin:${prev.flex}/bin:${prev.bison}/bin:${prev.autoconf}/bin:${prev.automake}/bin:${prev.texinfo}/bin:${prev.help2man}/bin"
        export CONFIG_SHELL="${prev.bash}/bin/bash"

        cd "$TMPDIR"
        ${unpack {
          src = src;
          dest = "binutils-2.35";
        }}
        cd binutils-2.35
        chmod -R u+w .

        # Pin source helpers that configure or make can execute directly.
        ${scriptFilter.setup}AOS_RUNTIME_SHELL="${prev.bash}/bin/bash" \
          "${prev.bash}/bin/bash" ${../../runtime-scripts.sh} ${scriptFilter.root}${scriptFilter.cleanup}

        # Touch pre-generated flex/bison/yacc files so they appear newer than sources
        find . -type f \( -name '*.l' -o -name '*.y' \) -exec touch {} + 2>/dev/null || true
        sleep 1
        find . -type f \( -name '*.c' -o -name '*.h' \) -exec touch {} + 2>/dev/null || true
        sleep 1
        find . \( -name 'configure' -o -name 'Makefile.in' -o -name 'aclocal.m4' -o -name 'config.h.in' \) -exec touch {} + 2>/dev/null || true
        find . \( -name '*.1' -o -name '*.info' \) -exec touch -t 200001010200.00 {} + 2>/dev/null || true

        # CC wrapper: always pass -static (libtool strips -static from LDFLAGS)
        mkdir -p "$TMPDIR/ccwrap"
        printf '#!${prev.bash}/bin/bash\nexec ${gcc}/bin/gcc -L${prev.glibc}/lib -static "$@"\n' > "$TMPDIR/ccwrap/gcc"
        printf '#!${prev.bash}/bin/bash\nexec ${gcc}/bin/g++ -L${prev.glibc}/lib -static "$@"\n' > "$TMPDIR/ccwrap/g++"
        chmod +x "$TMPDIR/ccwrap/gcc" "$TMPDIR/ccwrap/g++"
        ln -sf gcc "$TMPDIR/ccwrap/cc"
        ln -sf g++ "$TMPDIR/ccwrap/c++"

        mkdir -p "$TMPDIR/build"
        cd "$TMPDIR/build"

        CC="$TMPDIR/ccwrap/gcc" CXX="$TMPDIR/ccwrap/g++" \
        CFLAGS="-O2" \
        CXXFLAGS="-O2" \
        "${prev.bash}/bin/bash" "$TMPDIR/binutils-2.35/configure" \
          --prefix="$out" \
          --build=${hostPlatform.config} --host=${hostPlatform.config} --target=${hostPlatform.config} \
          --disable-shared --disable-nls \
          --disable-werror \
          --disable-plugins \
          --disable-gdb --disable-gdbserver --disable-libdecnumber \
          --disable-readline --disable-sim \
          --with-sysroot=/ \
          --program-transform-name=

        make SHELL="${prev.bash}/bin/bash" -j"$NIX_BUILD_CORES" AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true MAKEINFO="${prev.texinfo}/bin/makeinfo"
        make SHELL="${prev.bash}/bin/bash" install AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true MAKEINFO="${prev.texinfo}/bin/makeinfo"

        echo "binutils 2.35 installed to $out"
      ''
    ];
  }
  // {
    meta = {
      description = "GNU tools for manipulating binaries, version 2.35";
      homepage = "https://www.gnu.org/software/binutils/";
      license = "GPL-3.0-or-later";
      build = {
        os = "linux";
      };
      execute = {
        os = "linux";
      };
    };
  }
