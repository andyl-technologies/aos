##! GLSL and HLSL compiler with SPIR-V generation and optimization
{
  mkCmakePackage,
  fetchurl,
  buildPackages,
  lib,
  spirv-tools,
  gcc-libs,
}: let
  version = "1.4.321.0";
  googletestSrc = fetchurl {
    urls = ["https://github.com/google/googletest/archive/refs/tags/v1.14.0.tar.gz"];
    hash = "sha256-itWYxzrXluDYKAsILOvYKmMNc+c808cAV5OKZQG7pdc=";
  };
in
  mkCmakePackage {
    # The native compiler and shared libraries use the GNU/Linux C++ runtime.
    platformSupport = lib.packagePlatform.presets.linuxPublic;

    pname = "glslang";
    inherit version;
    src = fetchurl {
      urls = ["https://github.com/KhronosGroup/glslang/archive/refs/tags/vulkan-sdk-${version}.tar.gz"];
      hash = "sha256-yxTwWyW4MmVfRAo2sT+9Crg+UI1N5cLhnF+D62H21Vw=";
    };

    extraBuildDeps = [buildPackages.python3 buildPackages.pkg-config buildPackages.bash];
    runtimeDeps = [spirv-tools gcc-libs];
    propagatedDeps = [spirv-tools];
    passthru.evidenceSources = [googletestSrc];

    postUnpack = ''
      tar xf ${googletestSrc} -C External
      mv External/googletest-* External/googletest
    '';

    preConfigure = ''
      export NIX_LDFLAGS="$NIX_LDFLAGS -L${gcc-libs}/lib -Wl,-rpath,${gcc-libs}/lib"
    '';

    cmakeGenerator = "Ninja";
    # The installed optimizer is the exact SPIRV-Tools SDK revision
    # recorded in this release's known_good.json.
    cmakeFlags = [
      "-DBUILD_SHARED_LIBS=ON"
      "-DALLOW_EXTERNAL_SPIRV_TOOLS=ON"
      "-DGLSLANG_TESTS=ON"
      "-DSPIRV-Tools-opt_DIR=${spirv-tools}/lib/cmake/SPIRV-Tools-opt"
      "-DSPIRV-Tools_DIR=${spirv-tools}/lib/cmake/SPIRV-Tools"
    ];
    doCheck = true;
    ctestFlags = ["-j\"$NIX_BUILD_CORES\""];

    postInstall = ''
      mkdir -p "$out/share/licenses/glslang"
      cp LICENSE.txt "$out/share/licenses/glslang/"
    '';

    meta = {
      description = "GLSL and HLSL compiler with SPIR-V generation and optimization";
      homepage = "https://github.com/KhronosGroup/glslang";
      license = "BSD-3-Clause AND BSD-2-Clause AND MIT AND Apache-2.0";
    };
  }
