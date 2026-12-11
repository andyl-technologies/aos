# stdenv/toolchains/gcc11/bzip2.nix — bzip2 1.0.8 (RHEL 9)
#
# Built with THIS tier's GCC 11.5.0 + binutils 2.35 + glibc 2.34 so downstream
# tiers have a tier-native bzip2 for unpacking .tar.bz2 archives.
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
    url = "https://sourceware.org/pub/bzip2/bzip2-1.0.8.tar.gz";
    hash = "sha256-q1oDF27hBtPw+pDjgdpHjdrkBZGBU8yiSOaCzQxKImk=";
  };
in
  builtins.derivation {
    name = "bzip2-1.0.8";
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
        set -eu
        export PATH="${prev.coreutils}/bin:${gcc}/bin:${binutils}/bin:${prev.gnumake}/bin:${prev.sed}/bin:${prev.grep}/bin:${prev.gawk}/bin:${prev.findutils}/bin:${prev.tar}/bin:${prev.gzip}/bin:${prev.diffutils}/bin:${prev.bash}/bin:${prev.patch}/bin"

        cd "$TMPDIR"
        gzip -dc ${src} | tar xf -
        cd bzip2-1.0.8
        chmod -R u+w .

        AOS_RUNTIME_SHELL="${prev.bash}/bin/bash" \
          "${prev.bash}/bin/bash" ${../../runtime-scripts.sh} .

        make SHELL="${prev.bash}/bin/bash" \
          CC="${gcc}/bin/gcc -B${binutils}/bin/ -B${glibc}/lib/ -static" \
          AR="${binutils}/bin/ar" \
          RANLIB="${binutils}/bin/ranlib" \
          CFLAGS="-O2 -isystem ${glibc}/include -D_FILE_OFFSET_BITS=64" \
          LDFLAGS="-L${glibc}/lib -static" \
          PREFIX="$out" \
          -j"$NIX_BUILD_CORES" \
          bzip2 bzip2recover

        mkdir -p "$out/bin" "$out/lib" "$out/include"
        cp bzip2 "$out/bin/"
        cp bzip2recover "$out/bin/"
        ln -sf bzip2 "$out/bin/bunzip2"
        ln -sf bzip2 "$out/bin/bzcat"
        cp libbz2.a "$out/lib/"
        cp bzlib.h "$out/include/"

        echo "bzip2 1.0.8 installed to $out"
      ''
    ];
  }
  // {
    meta = {
      description = "bzip2 1.0.8 — block-sorting file compressor";
      homepage = "https://sourceware.org/bzip2/";
      license = "bzip2-1.0.6";
      build = {
        os = "linux";
      };
      execute = {
        os = "linux";
      };
    };
  }
