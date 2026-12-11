# stdenv/toolchains/gcc16/bzip2.nix — bzip2 1.0.8 (RHEL 10)
#
# bzip2 compression tool built with THIS tier's GCC 16.2.0. Required so that
# GNU tar can decompress .tar.bz2 source tarballs in the production stdenv.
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
        ${unpack {
          src = src;
          dest = "bzip2-1.0.8";
        }}
        cd bzip2-1.0.8
        chmod -R u+w .

        # Pin source helpers that configure or make can execute directly.
        AOS_RUNTIME_SHELL="${prev.bash}/bin/bash" \
          "${prev.bash}/bin/bash" ${../../runtime-scripts.sh} .

        # The construction compiler still names the preceding linker. This
        # libc uses RELR relocations, so select the current binutils explicitly.
        make SHELL="${prev.bash}/bin/bash" \
          CC="${gcc}/bin/gcc -B${binutils}/bin/ -B${glibc}/lib/" \
          AR="${binutils}/bin/ar" \
          CFLAGS="-O2 -fPIC -isystem ${glibc.dev}/include -D_FILE_OFFSET_BITS=64" \
          LDFLAGS="-L${glibc}/lib -Wl,-rpath,${glibc}/lib -Wl,--dynamic-linker,${glibc}/lib/${hostPlatform.dynamicLinker}" \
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
