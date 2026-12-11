##! pkgs/build-support/_builders/_cargo-build-linker.nix — Native Cargo build-script linker wrapper snippet.
##!
##! Emits a shell fragment that writes `.aos-build-tools/cargo-build-linker` and
##! exports `CARGO_TARGET_<BUILD_TRIPLE>_LINKER` pointing to it so Cargo build scripts
##! and proc macros link for the build machine without target search paths, SDKs, or hardening.
{
  lib,
  stdenv,
  buildPackages,
}: let
  nativeCargoTarget = lib.toUpper (builtins.replaceStrings ["-"] ["_"] stdenv.buildPlatform.config);
in ''
  # Build scripts and proc macros execute on the builder. Clear target
  # search paths, SDK variables, and hardening before invoking the native linker.
  mkdir -p .aos-build-tools
  cat > .aos-build-tools/cargo-build-linker <<'EOF'
  #!${buildPackages.bash}/bin/bash
  unset AOS_CROSS_COMPILING AOS_TARGET_ARCH AOS_TARGET_PLATFORM
  unset AOS_OBJECT_FORMAT AOS_RUST_TARGET AOS_GOARCH AOS_GOOS
  unset AOS_HARDENING_DISABLE AOS_HARDENING_ENABLE
  unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH
  unset LIBRARY_PATH MACOSX_DEPLOYMENT_TARGET SDKROOT
  unset NIX_CFLAGS_COMPILE NIX_CFLAGS_LINK NIX_LDFLAGS
  exec ${buildPackages.cc}/bin/cc "$@"
  EOF
  chmod +x .aos-build-tools/cargo-build-linker
  export CARGO_TARGET_${nativeCargoTarget}_LINKER="$PWD/.aos-build-tools/cargo-build-linker"
''
