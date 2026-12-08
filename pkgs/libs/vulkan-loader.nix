##! Vulkan ICD loader with XCB, Xlib, Xrandr and Wayland WSI
{
  mkCmakePackage,
  fetchurl,
  buildPackages,
  lib,
  vulkan-headers,
  libxcb,
  libx11,
  libxrandr,
  wayland,
}: let
  version = "1.4.321";
in
  mkCmakePackage {
    # The configured X11 and Wayland WSI uses the GNU/Linux graphics stack.
    platformSupport = lib.packagePlatform.presets.linuxPublic;

    pname = "vulkan-loader";
    inherit version;

    src = fetchurl {
      urls = ["https://github.com/KhronosGroup/Vulkan-Loader/archive/refs/tags/v${version}.tar.gz"];
      hash = "sha256-AGafa7LbNcjfB/CxGMCb/g6//sqtfYBkekKe7ODjesM=";
    };

    extraBuildDeps = [buildPackages.python3 buildPackages.pkg-config];
    runtimeDeps = [vulkan-headers libxcb libx11 libxrandr wayland];
    propagatedDeps = [vulkan-headers libxcb libx11 libxrandr wayland];

    cmakeGenerator = "Ninja";
    cmakeFlags = ["-DVulkanHeaders_DIR=${vulkan-headers}/share/cmake/VulkanHeaders"];
    doCheck = true;
    ctestFlags = ["-j\"$NIX_BUILD_CORES\""];

    postInstall = ''
      mkdir -p "$out/share/licenses/vulkan-loader"
      cp -R LICENSE* "$out/share/licenses/vulkan-loader/"
    '';

    meta = {
      description = "Vulkan ICD loader with XCB, Xlib, Xrandr and Wayland WSI";
      homepage = "https://github.com/KhronosGroup/Vulkan-Loader";
      license = "Apache-2.0";
    };
  }
