# stdenv/bootstrap/stage5-gawk.nix — GNU awk 3.0.6 from GCC 2.95.3 (glibc)
#
# Compiled with self-hosted GCC 2.95.3 linked against glibc 2.2.5.
# Uses configure/make.
#
# GNU awk 3.0.6 (November 2000) is era-appropriate for GCC 2.95.3.
#
# Builder: bash + coreutils (stage 4)
#
{
  gcc, # Self-hosted GCC 2.95.3
  glibc, # glibc 2.2.5
  linuxHeaders, # Linux kernel headers
  binutils, # binutils (stage 5 — provides ar, ranlib)
  bash, # bash 2.05b (stage 4)
  coreutils, # coreutils (stage 4)
  gnumake, # gnumake-tcc from stage 5
  sed, # sed (stage 4)
  grep, # grep (stage 4)
  patch, # patch (stage 4)
  diffutils, # diffutils (stage 4)
  gawk, # GNU awk (stage 4)
  tar, # GNU tar (stage 4)
  posix-tools,
  buildPlatform,
  ...
}: let
  system = buildPlatform.system;
  lib = import ./lib.nix;
  sources = import ./sources.nix;

  fetchSrc = import ../fetch-src.nix {inherit system;};

  src = fetchSrc {
    inherit (sources.gawk) url hash;
  };
in
  builtins.derivation {
    name = "gawk-3.0.6";
    inherit system;
    builder = "${bash}/bin/bash";
    args = [
      "-c"
      ''
        set -eu

        export PATH="${
          builtins.concatStringsSep ":" (
            builtins.map (p: "${p}/bin") [
              gcc
              binutils
              gnumake
              coreutils
              bash
              sed
              grep
              patch
              diffutils
              gawk
              tar
            ]
          )
        }"
        export CONFIG_SHELL="${bash}/bin/bash"
        export SHELL="${bash}/bin/bash"

        # Copy source to writable directory
        ${lib.unpackTarball {
          inherit posix-tools tar src;
          topDir = "gawk-${sources.gawk.version}";
        }}
        cd $TMPDIR/src

        ${lib.freezeAutotoolsMtimes}

        CC="${gcc}/bin/gcc" \
        CFLAGS="-I${glibc}/include -I${linuxHeaders}/include" \
        LDFLAGS="-static -L${glibc}/lib" \
        LIBS="-Wl,--start-group -lc -lnss_files -lnss_dns -lresolv -Wl,--end-group" \
        CONFIG_SHELL="${bash}/bin/bash" \
        ./configure \
          --prefix=$out \
          --build=i686-unknown-linux-gnu \
          --host=i686-unknown-linux-gnu \
          --disable-nls

        # Build only the main gawk binary (skip awklib which has pwcat —
        # it links getpwent/NSS symbols missing from our static bootstrap glibc)
        make gawk

        # Manual install (make install would try to build awklib)
        mkdir -p $out/bin
        cp gawk $out/bin/gawk
        ln -s gawk $out/bin/awk

        echo "GNU awk 3.0.6 built successfully"
      ''
    ];
  }
  // {
    meta = {
      description = "GNU awk pattern scanning and processing language, version 3.0.6";
      homepage = "https://www.gnu.org/software/gawk/";
      license = "GPL-2.0-or-later";
      build = {
        os = "linux";
        cpu = [
          "x86_64"
          "i686"
        ];
      };
      execute = {
        os = "linux";
        cpu = "i686";
      };
    };
  }
