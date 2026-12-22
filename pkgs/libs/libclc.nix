##! OpenCL built-in libraries, including Mesa SPIR-V targets
{
  mkCmakePackage,
  buildPackages,
  lib,
  stdenv,
}: let
  llvm = buildPackages.llvm;
  translator = buildPackages.spirv-llvm-translator;
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;
  libclcCmakeFlags = [
    "-DCMAKE_C_COMPILER=${buildPackages.cc}/bin/cc"
    "-DCMAKE_CXX_COMPILER=${buildPackages.cc}/bin/c++"
    "-DLLVM_DIR=${llvm}/lib/cmake/llvm"
    "-DLLVM_SPIRV=${translator}/bin/llvm-spirv"
  ];
  darwinBuildPlatformCmakeFlags =
    libclcCmakeFlags
    ++ [
      "-DCMAKE_AR=${buildPackages.stdenv.binutils}/bin/ar"
      "-DCMAKE_RANLIB=${buildPackages.stdenv.binutils}/bin/ranlib"
      "-DCMAKE_LINKER=${buildPackages.stdenv.binutils}/bin/ld"
      "-DCMAKE_NM=${buildPackages.stdenv.binutils}/bin/nm"
      "-DCMAKE_STRIP=${buildPackages.stdenv.binutils}/bin/strip"
    ];
in
  mkCmakePackage {
    # Device libraries contain IR; their generators execute only on the build platform.
    platformSupport = lib.packagePlatform.presets.anyHostPublic;

    pname = "libclc";
    inherit (llvm) version src;

    buildDeps = [
      buildPackages.python3
      buildPackages.cc
      llvm
      translator
    ];
    runtimeDeps = [];

    sourceRoot = "llvm-project-${llvm.version}.src";
    sourceDir = "libclc";
    cmakeGenerator = "Ninja";

    preConfigure =
      ''
        # Device libraries contain IR rather than host machine code. Keep
        # all upstream targets, including both Mesa SPIR-V environments.
        # The prepare-builtins generator executes on the build platform.
        unset C_INCLUDE_PATH CPATH CPLUS_INCLUDE_PATH LIBRARY_PATH
        unset NIX_CFLAGS_COMPILE NIX_LDFLAGS CFLAGS CXXFLAGS CPPFLAGS LDFLAGS
      ''
      # A cross stdenv exports the target's hardening tokens process-wide,
      # and the build-platform wrapper honors them: x86_64 GCC then rejects
      # aarch64's -mbranch-protection. Every compile here targets the build
      # platform, so let that wrapper apply its own default policy.
      + lib.optionalString stdenv.isCross ''
        unset AOS_HARDENING_ENABLE AOS_HARDENING_DISABLE
      ''
      # Darwin cross stdenv prepends macOS CMake flags (-DCMAKE_SYSTEM_NAME=Darwin,
      # -DCMAKE_OSX_SYSROOT, -DCMAKE_OSX_ARCHITECTURES) and exports Darwin tool
      # variables. libclc compiles only its build-platform prepare-builtins tool
      # before emitting target-independent GPU bitcode, so configure CMake strictly
      # for the build platform.
      + lib.optionalString isDarwinCross ''
        unset SDKROOT MACOSX_DEPLOYMENT_TARGET LD AR RANLIB STRIP NM OBJDUMP
        export CC="${buildPackages.cc}/bin/cc"
        export CXX="${buildPackages.cc}/bin/c++"
        cmakeFlags="${builtins.concatStringsSep " " darwinBuildPlatformCmakeFlags}"
      '';

    cmakeFlags = libclcCmakeFlags;

    postInstall = ''
      mkdir -p "$out/lib/pkgconfig" "$out/share/licenses/libclc"
      ln -s ../../share/pkgconfig/libclc.pc "$out/lib/pkgconfig/libclc.pc"
      cp libclc/LICENSE.TXT "$out/share/licenses/libclc/"
    '';

    meta = {
      description = "OpenCL built-in libraries for AMD, NVIDIA and Mesa SPIR-V targets";
      homepage = "https://libclc.llvm.org/";
      license = "Apache-2.0 WITH LLVM-exception";
    };
  }
