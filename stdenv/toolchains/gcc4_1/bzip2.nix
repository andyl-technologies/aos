# stdenv/toolchains/gcc4_1/bzip2.nix — bzip2 1.0.6 (RHEL 5)
#
# Built with THIS tier's GCC 4.1.2 + binutils 2.17 + glibc 2.5.
# bzip2 has a simple Makefile — no autoconf, no configure script.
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
    url = "https://sourceware.org/pub/bzip2/bzip2-1.0.6.tar.gz";
    hash = "sha256-ooSPNPzV1s9H3vAEYfy1KKBITY7e+CCNbS4pCdxh2c0=";
  };
in
  builtins.derivation {
    name = "bzip2-1.0.6";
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
          dest = "bzip2-1.0.6";
        }}
        cd bzip2-1.0.6
        chmod -R u+w .

        # Pin source helpers that configure or make can execute directly.
        AOS_RUNTIME_SHELL="${prev.bash}/bin/bash" \
          "${prev.bash}/bin/bash" ${../../runtime-scripts.sh} .

        make SHELL="${prev.bash}/bin/bash" \
          CC="${gcc}/bin/gcc -static" \
          CFLAGS="-O2 -I${glibc}/include -D_FILE_OFFSET_BITS=64" \
          LDFLAGS="-L${glibc}/lib -static -Wl,--whole-archive ${glibc}/lib/libnss_files.a ${glibc}/lib/libnss_dns.a ${glibc}/lib/libresolv.a -Wl,--no-whole-archive -Wl,-u,dl_iterate_phdr" \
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

        echo "bzip2 1.0.6 installed to $out"
      ''
    ];
  }
  // {
    meta = {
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
