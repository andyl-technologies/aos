# lib/testing/_integration-elf.nix — ELF metadata and binary inspection checks
#
# Provides headless microVM checks that inspect shared libraries and binaries
# for SONAME, RPATH/RUNPATH validity, exported symbols, and ELF interpreters.
{
  pkgs,
  mkVMTest,
}: let
  sonameHelperScript = builtins.readFile ./_integration-elf-soname.sh;
  linkHelperScript = builtins.readFile ./_integration-elf-link.sh;

  formatBinChecks = checkFn: pkg: bins:
    builtins.concatStringsSep "\n" (
      builtins.map (
        b: let
          binPath =
            if builtins.substring 0 1 b == "/"
            then "${pkg}${b}"
            else "${pkg}/bin/${b}";
        in ''
          check_pkg_bin ${checkFn} "${binPath}" "${b}"
        ''
      )
      bins
    );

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
      testScript =
        ''
          GREP_BIN="${pkgs.grep}/bin"
        ''
        + sonameHelperScript
        + ''
          echo "==> Checking SONAMEs"
          ${libChecks}
          finish_check "SONAME"
        '';
    };

  # Verify RPATH/RUNPATH entries point to valid Nix store directories.
  mkRPATHCheck = {
    pkg,
    bins,
  }:
    mkVMTest {
      name = "${pkg.pname or "pkg"}-rpath";
      rootfsDeps = [
        pkgs.elfutils
        pkgs.grep
        pkgs.sed
        pkg
      ];
      testScript =
        ''
          GREP_BIN="${pkgs.grep}/bin"
          SED_BIN="${pkgs.sed}/bin"
          PKG_ROOT="${pkg}"
        ''
        + linkHelperScript
        + ''
          ${formatBinChecks "check_rpath" pkg bins}
          finish_check "RPATH"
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
      testScript =
        ''
          GREP_BIN="${pkgs.grep}/bin"
        ''
        + sonameHelperScript
        + ''
          echo "==> Checking symbol exports"
          ${symbolChecks}
          finish_check "Symbol"
        '';
    };

  # Verify ELF interpreter exists on target binaries.
  mkDynLinkerCheck = {
    pkg,
    bins,
  }:
    mkVMTest {
      name = "${pkg.pname or "pkg"}-dynamic-linker";
      rootfsDeps = [
        pkgs.elfutils
        pkgs.grep
        pkgs.sed
        pkg
      ];
      testScript =
        ''
          GREP_BIN="${pkgs.grep}/bin"
          SED_BIN="${pkgs.sed}/bin"
          PKG_ROOT="${pkg}"
        ''
        + linkHelperScript
        + ''
          ${formatBinChecks "check_interp" pkg bins}
          finish_check "Dynamic linker"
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
