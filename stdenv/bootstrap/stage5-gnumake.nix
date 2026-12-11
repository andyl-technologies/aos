# stdenv/bootstrap/stage5-gnumake.nix — GNU Make 3.79.1 from GCC 2.95.3 (glibc)
#
# Compiled with self-hosted GCC 2.95.3 linked against glibc 2.2.5.
# Uses configure/make (via stage4 TCC-compiled make) instead of manual
# compilation.
#
# GNU Make 3.79.1 is chosen for maximal compatibility with GCC 2.95.3 era.
#
# Builder: bash + coreutils (stage 4)
#
{
  gcc, # Output of stage7-gcc.nix (self-hosted GCC 2.95.3)
  glibc, # Output of stage7-glibc.nix
  linuxHeaders, # Output of stage7-linux-headers.nix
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
  runtimeShell ? null,
  ...
}: let
  system = buildPlatform.system;
  lib = import ./lib.nix;

  sources = import ./sources.nix;

  fetchSrc = import ../fetch-src.nix {inherit system;};

  src = fetchSrc {
    inherit (sources.gnumake) url hash;
  };
in
  builtins.derivation {
    name = "make-3.79.1";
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
          topDir = "make-${sources.gnumake.version}";
        }}
        cd $TMPDIR/src

        ${
          if runtimeShell == null
          then ""
          else ''
            ${bash}/bin/bash ${../pin-make-shell.sh} "${runtimeShell}"

          ''
        }${lib.freezeAutotoolsMtimes}

        # Bypass automake sanity check (coreutils-tcc's ls -t is broken)
        ${bash}/bin/bash ${lib.bypassSanityCheck} configure

        CC="${gcc}/bin/gcc" \
        CFLAGS="-I${glibc}/include -I${linuxHeaders}/include" \
        LDFLAGS="-static -L${glibc}/lib" \
        LIBS="-Wl,--start-group -lc -lnss_files -lnss_dns -lresolv -Wl,--end-group" \
        CONFIG_SHELL="${bash}/bin/bash" \
        ./configure \
          --prefix=$out \
          --build=i686-unknown-linux-gnu \
          --host=i686-unknown-linux-gnu \
          --disable-nls \
          --disable-dependency-tracking

        make
        make install

        echo "GNU Make 3.79.1 built successfully"
      ''
    ];
  }
  // {
    meta = {
      description = "GNU Make 3.79.1 -- built from GCC 2.95.3 with glibc for bootstrap";
      homepage = "https://www.gnu.org/software/make/";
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
