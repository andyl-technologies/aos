# stdenv/bootstrap/stage5-sed.nix — GNU sed 4.0.9 from GCC 2.95.3 (glibc)
#
# Compiled with self-hosted GCC 2.95.3 linked against glibc 2.2.5.
# Uses configure/make.
#
# sed 4.0.9 uses autoconf 2.5x+, so it needs the same fixSubsScript/
# awkWrapper/patchConfigureScript workarounds as binutils for the broken
# sed-tcc pipe handling and gawk-tcc arithmetic.
#
# Builder: bash + coreutils (stage 4)
#
{
  gcc, # Output of stage5-gcc.nix (self-hosted GCC 2.95.3)
  glibc, # Output of stage5-glibc.nix
  linuxHeaders, # Output of stage5-linux-headers.nix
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
    inherit (sources.sed) url hash;
  };
in
  builtins.derivation {
    name = "sed-4.0.9";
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

        # ── Set up gawk wrapper (bypass TCC double-in-struct bug) ─────────
        mkdir -p $TMPDIR/wrappers
        {
          echo "#!${bash}/bin/bash"
          cat ${lib.awkWrapper}
        } > $TMPDIR/wrappers/gawk
        sed -i "s|GAWK_REAL_PATH|${gawk}/bin/gawk|g" $TMPDIR/wrappers/gawk
        chmod +x $TMPDIR/wrappers/gawk
        ln -s gawk $TMPDIR/wrappers/awk
        export PATH="$TMPDIR/wrappers:$PATH"

        # Copy source to writable directory
        ${lib.unpackTarball {
          inherit posix-tools tar src;
          topDir = "sed-${sources.sed.version}";
        }}
        cd $TMPDIR/src

        ${lib.freezeAutotoolsMtimes}

        # Bypass automake sanity check (coreutils-tcc's ls -t is broken)
        ${bash}/bin/bash ${lib.bypassSanityCheck} configure

        # ── Patch configure: replace broken sed pipeline ──────────────────
        REPLACEMENT='$CONFIG_SHELL ${lib.fixSubsScript} "$ac_delim" <conf$$subs.awk >>$CONFIG_STATUS || ac_write_fail=1'

        $CONFIG_SHELL ${lib.patchConfigureScript} "$REPLACEMENT" \
          < configure > configure.patched
        mv configure.patched configure
        chmod +x configure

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

        # The release tarball includes its versioned manual and man page.
        # Rebuilding sed makes that binary newer than the supplied man page;
        # do not invoke help2man/Perl before those tools have been bootstrapped.
        test -s doc/sed.1
        test -s doc/sed.info
        sed -i 's/^sed\.1:.*$/sed.1:/' doc/Makefile
        printf '\nsed.info: ;\n' >> doc/Makefile

        make SHELL="$CONFIG_SHELL"
        make SHELL="$CONFIG_SHELL" install

        echo "GNU sed 4.0.9 built successfully"
      ''
    ];
  }
  // {
    meta = {
      description = "GNU sed 4.0.9 — built from GCC 2.95.3 with glibc for bootstrap";
      homepage = "https://www.gnu.org/software/sed/";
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
