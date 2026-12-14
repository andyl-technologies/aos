##! Capstone — Multi-architecture disassembly engine
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  stdenv,
}: let
  version = "5.0.6";
  mkMakePackage = import ../build-support/_make-package.nix {
    inherit lib mkDerivation gnumake stdenv;
  };
in
  mkMakePackage {
    platformSupport = {
      build = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
      ];
      host = [
        {
          abi = ["gnu"];
          cpu = [stdenv.buildPlatform.constraints.cpu];
          os = ["linux"];
        }
      ];
      target = [];
      role = "public-package";
    };

    pname = "capstone";
    inherit version;
    src = fetchurl {
      urls = ["https://codeload.github.com/capstone-engine/capstone/tar.gz/refs/tags/${version}"];
      hash = "sha256-JA68g0xRquQcqSFdMZDMNy/RMrnFyKotXxnKDDJeKPk=";
    };

    runtimeDeps = [];

    # Upstream's codeload URL ends in the bare tag version rather than `.tar.gz`.
    unpackCmd = ''tar xf "$src"'';
    sourceRoot = "capstone-${version}";
    makeFlags = [
      ''SHELL="$CONFIG_SHELL"''
      ''PREFIX="$out"''
    ];
    doCheck = true;
    checkPhase = ''
      make -j"$NIX_BUILD_CORES" SHELL="$CONFIG_SHELL" PREFIX="$out" check
      # Upstream's check target prints FAILED but exits successfully.
      # Execute every built fixture directly so failures fail the package.
      export LD_LIBRARY_PATH="$PWD"
      test -x tests/test_basic
      for testExecutable in tests/test_*; do
        if test -x "$testExecutable"; then
          "$testExecutable" > /dev/null
        fi
      done
    '';
    postInstall = ''
      mkdir -p "$out/share/licenses/capstone"
      cp LICENSE.TXT "$out/share/licenses/capstone/LICENSE.TXT"
    '';

    meta = {
      description = "Multi-architecture disassembly library and command-line tool";
      homepage = "https://www.capstone-engine.org/";
      license = "BSD-3-Clause";
      mainProgram = "cstool";
    };
  }
