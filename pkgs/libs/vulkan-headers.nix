##! Vulkan public API headers and registry
{
  lib,
  mkCmakePackage,
  fetchurl,
}: let
  version = "1.4.321";
in
  mkCmakePackage {
    # The installed API headers and registry contain no host machine code.
    platformSupport = lib.packagePlatform.presets.anyHostPublic;

    pname = "vulkan-headers";
    inherit version;

    src = fetchurl {
      urls = ["https://github.com/KhronosGroup/Vulkan-Headers/archive/refs/tags/v${version}.tar.gz"];
      hash = "sha256-fBh0+Rhtnn1SReJ5zcyqd6Zu2PUocbQoYwrrdx3HYjw=";
    };

    runtimeDeps = [];
    cmakeGenerator = "Ninja";
    cmakeBuildType = null;
    doBuild = false;

    postInstall = ''
      mkdir -p "$out/share/licenses/vulkan-headers"
      cp -R LICENSE* "$out/share/licenses/vulkan-headers/"
    '';

    meta = {
      description = "Vulkan API headers and protocol registry";
      homepage = "https://github.com/KhronosGroup/Vulkan-Headers";
      license = "MIT OR Apache-2.0";
    };
  }
