##! AVIF codec library for Sharp's image-format contract.
{
  mkCmakePackage,
  fetchurl,
  buildPackages,
  libaom,
  libsharpyuv,
}: let
  version = "1.23.2";
in
  mkCmakePackage {
    pname = "sharp-libheif";
    inherit version;
    src = fetchurl {
      urls = ["https://github.com/strukturag/libheif/releases/download/v${version}/libheif-${version}.tar.gz"];
      hash = "019l2i84dynmv8ixcrpg0ihxyi7j153pf14b25nm716w34fx9mcb";
    };
    extraBuildDeps = [buildPackages.pkg-config];
    runtimeDeps = [libaom libsharpyuv];
    propagatedDeps = [libaom libsharpyuv];
    # Sharp's distributed libvips supports AVIF, not HEVC/AVC playback.
    # Keep this private variant separate from any general libheif package.
    cmakeFlags = [
      "-DBUILD_SHARED_LIBS=ON"
      "-DBUILD_TESTING=ON"
      "-DENABLE_PLUGIN_LOADING=OFF"
      "-DWITH_EXAMPLES=OFF"
      "-DWITH_LIBDE265=OFF"
      "-DWITH_X265=OFF"
      "-DWITH_X264=OFF"
      "-DWITH_OpenH264_DECODER=OFF"
      "-DWITH_AOM_DECODER=ON"
      "-DWITH_AOM_ENCODER=ON"
      "-DWITH_LIBSHARPYUV=ON"
    ];
    doCheck = true;
    postInstall = ''
      mkdir -p "$out/share/licenses/sharp-libheif"
      cp COPYING "$out/share/licenses/sharp-libheif/"
    '';
    meta = {
      description = "AVIF encoding and decoding for Sharp";
      homepage = "https://github.com/strukturag/libheif";
      license = "LGPL-3.0-or-later";
    };
  }
