# stdenv/bootstrap/stage5-findutils.nix — GNU findutils 4.1 from GCC 2.95.3 (glibc)
#
# Compiled with self-hosted GCC 2.95.3 linked against glibc 2.2.5.
# Uses configure/make.
#
# GNU findutils 4.1 (1994) provides find, xargs, and locate.
# Last release in the 4.1.x series before the 4.2 rewrite.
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
    inherit (sources.findutils) url hash;
  };
in
  builtins.derivation {
    name = "findutils-4.1";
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
          topDir = "findutils-${sources.findutils.version}";
        }}
        cd $TMPDIR/src

        ${lib.freezeAutotoolsMtimes}

        # Bypass automake sanity check (coreutils-tcc's ls -t is broken)
        ${bash}/bin/bash ${lib.bypassSanityCheck} configure

        # glibc 2.2.5 hides FNM_CASEFOLD behind GNU feature visibility, but
        # enabling all GNU declarations conflicts with findutils 4.1's legacy
        # basename declaration. Expose only the stable fnmatch flag bit that
        # pred.c needs for -iname and -ipath.
        CC="${gcc}/bin/gcc" \
        CFLAGS="-DFNM_CASEFOLD=16 -I${glibc}/include -I${linuxHeaders}/include" \
        LDFLAGS="-static -L${glibc}/lib" \
        LIBS="-Wl,--start-group -lc -lnss_files -lnss_dns -lresolv -Wl,--end-group" \
        CONFIG_SHELL="${bash}/bin/bash" \
        ./configure \
          --prefix=$out \
          --build=i686-unknown-linux-gnu \
          --host=i686-unknown-linux-gnu \
          --disable-nls

        make
        make install

        # findutils is a bootstrap PATH dependency for every later GCC tier.
        # Do not publish a partial output: a missing find otherwise surfaces
        # much later as misleading GCC_NO_EXECUTABLES link-test failures.
        test -x "$out/bin/find" || { echo "FATAL: find not installed"; exit 1; }
        test -x "$out/bin/xargs" || { echo "FATAL: xargs not installed"; exit 1; }

        echo "GNU findutils 4.1 built successfully"
      ''
    ];
  }
  // {
    meta = {
      description = "GNU find, xargs, and locate utilities, version 4.1";
      homepage = "https://www.gnu.org/software/findutils/";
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
