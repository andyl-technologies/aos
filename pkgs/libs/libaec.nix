##! libaec — Adaptive entropy coding and SZIP compatibility libraries
{
  mkCmakePackage,
  fetchurl,
  buildPackages,
  stdenv,
}: let
  version = "1.1.4";
  buildMake = buildPackages.writeShellScriptBin "make" ''
    exec ${buildPackages.gnumake}/bin/make SHELL=${buildPackages.bash}/bin/bash "$@"
  '';
in
  mkCmakePackage {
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

    pname = "libaec";
    inherit version;
    src = fetchurl {
      name = "libaec-${version}.tar.gz";
      urls = ["https://codeload.github.com/Deutsches-Klimarechenzentrum/libaec/tar.gz/refs/tags/v${version}"];
      hash = "sha256-emQySjf3X5bKjg9tGtnRMFewE7taBSmMQ0afZHakAjI=";
    };

    extraBuildDeps = [buildMake];
    runtimeDeps = [];
    cmakeFlags = [
      "-DCMAKE_MAKE_PROGRAM=${buildMake}/bin/make"
      "-DBUILD_SHARED_LIBS=ON"
      "-DBUILD_TESTING=ON"
    ];
    doCheck = true;
    ctestFlags = ["--no-tests=error"];
    postInstall = ''
      mkdir -p "$out/share/licenses/libaec"
      cp LICENSE.txt "$out/share/licenses/libaec/LICENSE.txt"
    '';

    meta = {
      description = "Lossless adaptive entropy coding with SZIP-compatible encoding and decoding";
      homepage = "https://github.com/Deutsches-Klimarechenzentrum/libaec";
      license = "BSD-2-Clause";
    };
  }
