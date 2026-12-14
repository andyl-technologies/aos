##! pkgs/build-support/_builders/_cc-for-build.nix — Native CC_FOR_BUILD wrapper snippet for cross builds.
##!
##! Emits a shell fragment that writes `.aos-build-tools/cc-for-build` (and
##! optionally `cxx-for-build`) and exports the corresponding build-compiler
##! variables so build-time code generators run on the build machine without
##! target SDK, include, library, or architecture flags.
{
  nativeCc ? "$BUILD_CC",
  preserveHardening ? true,
  envVar ? "CC_FOR_BUILD",
  wrapperName ? "cc-for-build",
  cxx ? false,
  nativeCxx ? "$BUILD_CXX",
  cxxEnvVar ? "CXX_FOR_BUILD",
  cxxWrapperName ? "cxx-for-build",
}: let
  mkWrapper = {
    compilerVar,
    nativeCompiler,
    targetEnvVar,
    targetWrapperName,
  }:
    if preserveHardening
    then ''
      ${compilerVar}="${nativeCompiler}"
      mkdir -p .aos-build-tools
      cat > .aos-build-tools/${targetWrapperName} <<EOF
      #!$CONFIG_SHELL
      native_hardening=
      for token in \$AOS_HARDENING_ENABLE; do
        case "\$token" in
          pacret) ;;
          *) native_hardening="\$native_hardening \$token" ;;
        esac
      done
      export AOS_HARDENING_ENABLE="\$native_hardening"
      unset AOS_TARGET_ARCH AOS_TARGET_PLATFORM
      unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH LIBRARY_PATH
      unset MACOSX_DEPLOYMENT_TARGET NIX_CFLAGS_COMPILE NIX_LDFLAGS SDKROOT
      exec "${"$" + compilerVar}" "\$@"
      EOF
      chmod +x .aos-build-tools/${targetWrapperName}
      export ${targetEnvVar}="$PWD/.aos-build-tools/${targetWrapperName}"
    ''
    else ''
      ${compilerVar}="${nativeCompiler}"
      mkdir -p .aos-build-tools
      cat > .aos-build-tools/${targetWrapperName} <<EOF
      #!$CONFIG_SHELL
      unset AOS_HARDENING_ENABLE AOS_TARGET_ARCH AOS_TARGET_PLATFORM
      unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH LIBRARY_PATH
      unset MACOSX_DEPLOYMENT_TARGET NIX_CFLAGS_COMPILE NIX_LDFLAGS SDKROOT
      exec "${"$" + compilerVar}" "\$@"
      EOF
      chmod +x .aos-build-tools/${targetWrapperName}
      export ${targetEnvVar}="$PWD/.aos-build-tools/${targetWrapperName}"
    '';
in
  (mkWrapper {
    compilerVar = "native_cc";
    nativeCompiler = nativeCc;
    targetEnvVar = envVar;
    targetWrapperName = wrapperName;
  })
  + (
    if cxx
    then
      mkWrapper {
        compilerVar = "native_cxx";
        nativeCompiler = nativeCxx;
        targetEnvVar = cxxEnvVar;
        targetWrapperName = cxxWrapperName;
      }
    else ""
  )
