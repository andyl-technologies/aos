# stdenv/toolchains/gcc14/xz.nix — XZ Utils 5.6.4
#
# XZ compression tool built with THIS tier's GCC 14.3.0. Required so that
# GNU tar can decompress .tar.xz source tarballs in the production stdenv.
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

        # CC wrapper: always pass -static (libtool strips -static from LDFLAGS)
        mkdir -p "$TMPDIR/ccwrap"
        printf '#!${prev.bash}/bin/bash\nexec ${gcc}/bin/gcc -L${glibc.static}/lib -L${glibc}/lib -static -no-pie "$@"\n' > "$TMPDIR/ccwrap/gcc"
        chmod +x "$TMPDIR/ccwrap/gcc"
        export PATH="$TMPDIR/ccwrap:$PATH"

        cd "$TMPDIR"
        ${unpack {
          src = src;
          dest = "xz-5.6.4";
        }}
        cd xz-5.6.4
        chmod -R u+w .

        # Pin source helpers that configure or make can execute directly.
        AOS_RUNTIME_SHELL="${prev.bash}/bin/bash" \
          "${prev.bash}/bin/bash" ${../../runtime-scripts.sh} .

        export LIBRARY_PATH="${glibc}/lib"
        CC="$TMPDIR/ccwrap/gcc" \
        CFLAGS="-O2 -isystem ${glibc.dev}/include" \
        CPPFLAGS="-isystem ${glibc.dev}/include" \
        LDFLAGS="-L${glibc}/lib -no-pie" \
        "${prev.bash}/bin/bash" ./configure \
          --prefix="$out" \
          --disable-shared \
          --enable-static \
          --disable-nls \
          --disable-doc

        make SHELL="${prev.bash}/bin/bash" -j"$NIX_BUILD_CORES"
        make SHELL="${prev.bash}/bin/bash" install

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
