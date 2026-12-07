##! LLVM and SPIR-V bidirectional translator
{
  mkCmakePackage,
  fetchurl,
  buildPackages,
  lib,
  llvm,
  spirv-tools,
}: let
  version = "22.1.0";
  headersSrc = fetchurl {
    urls = ["https://github.com/KhronosGroup/SPIRV-Headers/archive/9268f3057354a2cb65991ba5f38b16d81e803692.tar.gz"];
    hash = "sha256-BFAn38xzi22XDEm5K64wzbIsMKnz6EGcPYGSE1UAS5Q=";
  };
in
  mkCmakePackage {
    # The native translator links the GNU/Linux LLVM and SPIR-V libraries.
    platformSupport = lib.packagePlatform.presets.linuxPublic;

    pname = "spirv-llvm-translator";
    inherit version;

    src = fetchurl {
      urls = ["https://github.com/KhronosGroup/SPIRV-LLVM-Translator/archive/refs/tags/v${version}.tar.gz"];
      hash = "sha256-pdR2QEq4isDRSCEdpQQoF4yJyu+K+AQqPKjnHljtlCc=";
    };

    extraBuildDeps = [buildPackages.python3 buildPackages.pkg-config];
    runtimeDeps = [llvm spirv-tools];
    propagatedDeps = [llvm spirv-tools];
    passthru.evidenceSources = [headersSrc];

    postUnpack = ''
      # Use the exact header revision pinned by this translator release.
      tar xf ${headersSrc}
      mv SPIRV-Headers-* spirv-headers
    '';

    cmakeGenerator = "Ninja";
    cmakeFlags = [
      "-DBUILD_SHARED_LIBS=ON"
      "-DLLVM_LINK_LLVM_DYLIB=ON"
      "-DLLVM_DIR=${llvm}/lib/cmake/llvm"
      "-DLLVM_SPIRV_ENABLE_LIBSPIRV_DIS=ON"
    ];
    cmakeConfigureFlags = ''-DLLVM_EXTERNAL_SPIRV_HEADERS_SOURCE_DIR="$PWD/spirv-headers"'';
    doCheck = true;
    ctestFlags = ["-j\"$NIX_BUILD_CORES\""];

    postInstall = ''
      mkdir -p "$out/share/licenses/spirv-llvm-translator"
      cp -R LICENSE* "$out/share/licenses/spirv-llvm-translator/"
    '';

    meta = {
      description = "LLVM and SPIR-V bidirectional translator";
      homepage = "https://github.com/KhronosGroup/SPIRV-LLVM-Translator";
      license = "NCSA";
    };
  }
