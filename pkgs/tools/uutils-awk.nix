##! uutils awk — experimental Rust AWK interpreter.
{
  lib,
  mkCargoPackage,
  fetchCargoVendor,
  fetchurl,
  llvm,
  glibc,
  linux-headers,
  stdenv,
  buildPackages,
}: let
  buildLlvm =
    if stdenv.isCross
    then buildPackages.llvm
    else llvm;
in
  import ./_uutils-package.nix {
    inherit lib mkCargoPackage fetchCargoVendor fetchurl;
  } {
    repo = "awk";
    version = "0.1.0";
    revision = "5e3a13c917fb470893c6fed71dc9413e30e3b146";
    srcHash = "sha256-1knKBhGbindexCiS/LSelH1eb0ex60SMUUYmB/lD2Yo=";
    # The lockfile contains a Git dependency; lockfile-driven vendoring keeps it offline.
    useCargoVendor = true;
    cargoHash = "sha256-Zt3kc2GMuCZwXb4cWYtwAmMMshRyeabAImePFngjczs=";
    description = "Experimental Rust AWK interpreter";
    license = "MIT OR Apache-2.0";
    mainProgram = "awk";
    toolCheck = self: {
      command = "printf 'one two\\n' | ${self}/bin/awk '{print $2}'";
      expectedOutput = "two";
    };
    extraAttrs = {
      cargoFlags = "--bin awk";
      buildDeps = [buildLlvm];
      # Upstream's release-only linear-register assertion currently fails to
      # compile; debug assertions select its runtime assertion instead.
      CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS = "true";
      LIBCLANG_PATH = "${buildLlvm}/lib";
      preBuild =
        if stdenv.hostPlatform.isDarwin
        then ''
          export BINDGEN_EXTRA_CLANG_ARGS="--target=${stdenv.hostPlatform.config} -isysroot ${stdenv.sdk} -isystem ${stdenv.sdk}/usr/include"
        ''
        else ''
          gcc_include=$("$CC" -print-file-name=include)
          export BINDGEN_EXTRA_CLANG_ARGS="-isystem $gcc_include -isystem ${glibc.dev}/include -isystem ${linux-headers}/include"
        '';
    };
  }
