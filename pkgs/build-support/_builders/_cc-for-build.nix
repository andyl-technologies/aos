##! pkgs/build-support/_builders/_cc-for-build.nix — Native CC_FOR_BUILD wrapper snippet for cross builds.
##!
##! Emits a shell fragment that writes `.aos-build-tools/cc-for-build` and
##! exports `CC_FOR_BUILD` pointing to it so build-time code generators run on
##! the build machine without target SDK, include, library, or architecture flags.
{
  nativeCc ? "$BUILD_CC",
  preserveHardening ? true,
}:
if preserveHardening
then ''
  native_cc="${nativeCc}"
  mkdir -p .aos-build-tools
  cat > .aos-build-tools/cc-for-build <<EOF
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
  exec "$native_cc" "\$@"
  EOF
  chmod +x .aos-build-tools/cc-for-build
  export CC_FOR_BUILD="$PWD/.aos-build-tools/cc-for-build"
''
else ''
  native_cc="${nativeCc}"
  mkdir -p .aos-build-tools
  cat > .aos-build-tools/cc-for-build <<EOF
  #!$CONFIG_SHELL
  unset AOS_HARDENING_ENABLE AOS_TARGET_ARCH AOS_TARGET_PLATFORM
  unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH LIBRARY_PATH
  unset MACOSX_DEPLOYMENT_TARGET NIX_CFLAGS_COMPILE NIX_LDFLAGS SDKROOT
  exec "$native_cc" "\$@"
  EOF
  chmod +x .aos-build-tools/cc-for-build
  export CC_FOR_BUILD="$PWD/.aos-build-tools/cc-for-build"
''
