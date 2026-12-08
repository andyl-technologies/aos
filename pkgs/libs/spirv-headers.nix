##! SPIR-V public API headers and grammar registry
{
  mkCmakePackage,
  fetchurl,
  buildPackages,
  lib,
}: let
  version = "1.4.321.0";
in
  mkCmakePackage {
    # The installed API headers and grammar registry contain no host machine code.
    platformSupport = lib.packagePlatform.presets.anyHostPublic;

    pname = "spirv-headers";
    inherit version;

    src = fetchurl {
      urls = ["https://github.com/KhronosGroup/SPIRV-Headers/archive/refs/tags/vulkan-sdk-${version}.tar.gz"];
      hash = "sha256-W76pJWY9TNK6sj761Th08nGCSKc9yvndId/4y0jmAvw=";
    };

    extraBuildDeps = [buildPackages.python3 buildPackages.pkg-config];
    runtimeDeps = [];
    propagatedDeps = [];

    cmakeGenerator = "Ninja";
    doCheck = true;
    ctestFlags = ["-j\"$NIX_BUILD_CORES\""];

    postInstall = ''
      mkdir -p "$out/share/licenses/spirv-headers"
      cp -R LICENSE* "$out/share/licenses/spirv-headers/"
    '';

    meta = {
      description = "SPIR-V public API headers and grammar registry";
      homepage = "https://github.com/KhronosGroup/SPIRV-Headers";
      license = "Apache-2.0";
    };
  }
