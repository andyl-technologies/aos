# lib/testing/_integration-elf.nix — ELF metadata and binary inspection checks
#
# Provides headless microVM checks that inspect shared libraries and binaries
# for SONAME, RPATH/RUNPATH validity, exported symbols, and ELF interpreters.
{
  pkgs,
  mkVMTest,
}: let
  # Verify SONAME exists on shared libraries.
  mkSONAMECheck = {
    pkg,
    libs,
  }: let
    libChecks = builtins.concatStringsSep "\n" (
      builtins.map (l: ''
        check_soname "${pkg}/lib/${l}" "${l}"
      '')
      libs
    );
  in
    mkVMTest {
      name = "${pkg.pname or "pkg"}-soname";
      rootfsDeps = [
        pkgs.elfutils
        pkgs.grep
        pkgs.sed
        pkg
      ];
      testScript = ''
        FAIL=0

        check_soname() {
          LIB_PATH="$1"
          LIB_NAME="$2"

          if [ ! -f "$LIB_PATH" ]; then
            echo "SKIP: $LIB_NAME ($LIB_PATH not found)"
            return
          fi

          SONAME_LINE=$(readelf -d "$LIB_PATH" 2>/dev/null | ${pkgs.grep}/bin/grep SONAME || true)
          if [ -z "$SONAME_LINE" ]; then
            echo "FAIL: $LIB_NAME has no SONAME"
            FAIL=1
            return
          fi
          echo "PASS: $LIB_NAME SONAME: $SONAME_LINE"
        }

        echo "==> Checking SONAMEs"
        ${libChecks}

        if [ "$FAIL" -ne 0 ]; then
          echo "==> SONAME check FAILED"
          exit 1
        fi
        echo "==> All SONAME checks passed"
      '';
    };

  # Verify RPATH/RUNPATH entries point to valid Nix store directories.
  mkRPATHCheck = {
    pkg,
    bins,
  }: let
    binChecks = builtins.concatStringsSep "\n" (
      builtins.map (
        b: let
          # Support both bin/ and sbin/ — try both paths
          binPath =
            if builtins.substring 0 1 b == "/"
            then "${pkg}${b}"
            else "${pkg}/bin/${b}";
        in ''
          if [ -f "${binPath}" ]; then
            check_rpath "${binPath}" "${b}"
          elif [ -f "${pkg}/sbin/${b}" ]; then
            check_rpath "${pkg}/sbin/${b}" "${b}"
          else
            echo "SKIP: ${b} not found in ${pkg}/bin/ or ${pkg}/sbin/"
          fi
        ''
      )
      bins
    );
  in
    mkVMTest {
      name = "${pkg.pname or "pkg"}-rpath";
      rootfsDeps = [
        pkgs.elfutils
        pkgs.grep
        pkgs.sed
        pkg
      ];
      testScript = ''
        FAIL=0

        check_rpath() {
          BINARY="$1"
          LABEL="$2"

          echo "==> Checking RPATH for $LABEL ($BINARY)"

          RPATH_LINE=$(readelf -d "$BINARY" 2>/dev/null | ${pkgs.grep}/bin/grep -E 'RPATH|RUNPATH' || true)

          if [ -z "$RPATH_LINE" ]; then
            echo "  WARN: $LABEL has no RPATH/RUNPATH"
            return
          fi

          echo "  $RPATH_LINE"

          RPATH_VAL=$(echo "$RPATH_LINE" | ${pkgs.sed}/bin/sed 's/.*\[//' | ${pkgs.sed}/bin/sed 's/\]//')

          OLD_IFS="$IFS"
          IFS=":"
          for dir in $RPATH_VAL; do
            IFS="$OLD_IFS"

            case "$dir" in
              /usr/lib*|/lib|/lib64)
                echo "  FAIL: $LABEL has non-Nix RPATH entry: $dir"
                FAIL=1
                ;;
            esac

            if [ ! -d "$dir" ]; then
              echo "  FAIL: $LABEL RPATH directory does not exist: $dir"
              FAIL=1
            else
              echo "  OK: $dir exists"
            fi
          done
          IFS="$OLD_IFS"
        }

        ${binChecks}

        if [ "$FAIL" -ne 0 ]; then
          echo "==> RPATH check FAILED"
          exit 1
        fi
        echo "==> All RPATH checks passed"
      '';
    };

  # Verify symbols are exported from a shared library.
  mkSymbolCheck = {
    pkg,
    libName,
    symbols,
  }: let
    symbolChecks = builtins.concatStringsSep "\n" (
      builtins.map (sym: ''
        check_symbol "${pkg}/lib/${libName}" "${libName}" "${sym}"
      '')
      symbols
    );
  in
    mkVMTest {
      name = "${pkg.pname or "pkg"}-symbols";
      rootfsDeps = [
        pkgs.binutils
        pkgs.grep
        pkg
      ];
      testScript = ''
        FAIL=0

        check_symbol() {
          LIB_PATH="$1"
          LIB_NAME="$2"
          SYMBOL="$3"

          if [ ! -f "$LIB_PATH" ]; then
            echo "SKIP: $LIB_NAME ($LIB_PATH not found)"
            return
          fi

          if nm -D "$LIB_PATH" 2>/dev/null | ${pkgs.grep}/bin/grep -q " T $SYMBOL"; then
            echo "PASS: $LIB_NAME exports $SYMBOL"
          else
            echo "FAIL: $LIB_NAME missing symbol $SYMBOL"
            FAIL=1
          fi
        }

        echo "==> Checking symbol exports"
        ${symbolChecks}

        if [ "$FAIL" -ne 0 ]; then
          echo "==> Symbol check FAILED"
          exit 1
        fi
        echo "==> All symbol checks passed"
      '';
    };

  # Verify ELF interpreter exists on target binaries.
  mkDynLinkerCheck = {
    pkg,
    bins,
  }: let
    binChecks = builtins.concatStringsSep "\n" (
      builtins.map (
        b: let
          binPath =
            if builtins.substring 0 1 b == "/"
            then "${pkg}${b}"
            else "${pkg}/bin/${b}";
        in ''
          if [ -f "${binPath}" ]; then
            check_interp "${binPath}" "${b}"
          elif [ -f "${pkg}/sbin/${b}" ]; then
            check_interp "${pkg}/sbin/${b}" "${b}"
          else
            echo "SKIP: ${b} not found in ${pkg}/bin/ or ${pkg}/sbin/"
          fi
        ''
      )
      bins
    );
  in
    mkVMTest {
      name = "${pkg.pname or "pkg"}-dynamic-linker";
      rootfsDeps = [
        pkgs.elfutils
        pkgs.grep
        pkgs.sed
        pkg
      ];
      testScript = ''
        FAIL=0

        check_interp() {
          BINARY="$1"
          LABEL="$2"

          echo "==> Checking dynamic linker for $LABEL ($BINARY)"

          INTERP_LINE=$(readelf -l "$BINARY" 2>/dev/null | ${pkgs.grep}/bin/grep "interpreter" || true)

          if [ -z "$INTERP_LINE" ]; then
            echo "  INFO: $LABEL has no interpreter (possibly static)"
            return
          fi

          echo "  $INTERP_LINE"

          INTERP=$(echo "$INTERP_LINE" | ${pkgs.sed}/bin/sed 's/.*interpreter: //' | ${pkgs.sed}/bin/sed 's/\].*//')

          if [ -z "$INTERP" ]; then
            echo "  FAIL: could not parse interpreter path for $LABEL"
            FAIL=1
            return
          fi

          if [ -f "$INTERP" ]; then
            echo "  PASS: interpreter exists: $INTERP"
          else
            echo "  FAIL: interpreter does not exist: $INTERP"
            FAIL=1
          fi
        }

        ${binChecks}

        if [ "$FAIL" -ne 0 ]; then
          echo "==> Dynamic linker check FAILED"
          exit 1
        fi
        echo "==> All dynamic linker checks passed"
      '';
    };
in {
  inherit
    mkSONAMECheck
    mkRPATHCheck
    mkSymbolCheck
    mkDynLinkerCheck
    ;
}
