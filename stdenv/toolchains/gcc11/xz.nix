# stdenv/toolchains/gcc11/xz.nix — XZ Utils 5.6.4 (RHEL 9)
#
# Built with THIS tier's GCC 11.5.0 + binutils 2.35 + glibc 2.34 so downstream
# tiers have a tier-native xz for unpacking .tar.xz archives.
{
  prev,
  gcc,
  binutils,
  glibc,
  buildPlatform,
  hostPlatform,
}: let
  fetchSrc = import ../../fetch-src.nix {system = buildPlatform.system;};

  src = fetchSrc {
    url = "https://github.com/tukaani-project/xz/releases/download/v5.6.4/xz-5.6.4.tar.gz";
    hash = "sha256-Jp4/LlEsvTMUhJmCAU3BmaeyFIz1yRztxttims314Js=";
  };
in
  builtins.derivation {
    name = "xz-5.6.4";
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
        set -eu
        export PATH="${prev.coreutils}/bin:${gcc}/bin:${binutils}/bin:${prev.gnumake}/bin:${prev.sed}/bin:${prev.grep}/bin:${prev.gawk}/bin:${prev.findutils}/bin:${prev.tar}/bin:${prev.gzip}/bin:${prev.diffutils}/bin:${prev.bash}/bin:${prev.patch}/bin"
        export CONFIG_SHELL="${prev.bash}/bin/bash"

        # Libtool strips -static from LDFLAGS; wrap CC so static linking sticks.
        mkdir -p "$TMPDIR/ccwrap"
        cat > "$TMPDIR/ccwrap/gcc" <<'AOS_XZ_CC'
        #!${prev.bash}/bin/bash
        compile=
        for arg; do
          case "$arg" in
            -c|-E|-S) compile=1 ;;
          esac
        done
        if [ -z "$compile" ]; then
          exec ${gcc}/bin/gcc -B${binutils}/bin/ -B${glibc}/lib/ -isystem ${glibc}/include "$@" -L${glibc}/lib -static
        fi
        exec ${gcc}/bin/gcc -B${binutils}/bin/ -isystem ${glibc}/include "$@"
        AOS_XZ_CC
        chmod +x "$TMPDIR/ccwrap/gcc"
        export PATH="$TMPDIR/ccwrap:$PATH"

        cd "$TMPDIR"
        gzip -dc ${src} | tar xf -
        cd xz-5.6.4
        chmod -R u+w .

        AOS_RUNTIME_SHELL="${prev.bash}/bin/bash" \
          "${prev.bash}/bin/bash" ${../../runtime-scripts.sh} .

        export LIBRARY_PATH="${glibc}/lib"
        CC="$TMPDIR/ccwrap/gcc" \
        AR="${binutils}/bin/ar" \
        RANLIB="${binutils}/bin/ranlib" \
        CFLAGS="-O2 -isystem ${glibc}/include" \
        CPPFLAGS="-isystem ${glibc}/include" \
        LDFLAGS="-L${glibc}/lib -static" \
        "$CONFIG_SHELL" ./configure \
          --prefix="$out" \
          --build=${buildPlatform.config} \
          --host=${hostPlatform.config} \
          --disable-shared \
          --enable-static \
          --disable-nls \
          --disable-doc \
          --disable-threads \
          --disable-scripts

        make SHELL="$CONFIG_SHELL" -j"$NIX_BUILD_CORES"
        make SHELL="$CONFIG_SHELL" install

        echo "XZ Utils 5.6.4 installed to $out"
      ''
    ];
  }
  // {
    meta = {
      description = "XZ Utils 5.6.4 — LZMA compression";
      homepage = "https://tukaani.org/xz/";
      license = "GPL-2.0-or-later";
      build = {
        os = "linux";
      };
      execute = {
        os = "linux";
      };
    };
  }
