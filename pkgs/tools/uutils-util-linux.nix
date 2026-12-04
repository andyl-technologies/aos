##! uutils util-linux — Rust Linux system utilities.
{
  lib,
  mkCargoPackage,
  fetchCargoDeps,
  fetchurl,
  pkg-config,
  util-linux,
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
    inherit lib mkCargoPackage fetchCargoDeps fetchurl;
  } {
    repo = "util-linux";
    version = "0.0.1";
    revision = "5fe0580eb51e5d795798afed2b0c9dd41f6a93ce";
    srcHash = "sha256-asu+7qIuZHeTMjfkgheg7NlvciEYQaettrRO8fZKshk=";
    cargoHash = "sha256-uUdlln+QN5Zo2UDZvOWIz6cH/JRPiB8Cy3cxC/BdZxk=";
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    description = "Rust Linux system utilities";
    mainProgram = "util-linux";
    toolCheck = self: {
      command = "printf 'abc\\n' | ${self}/bin/rev";
      expectedOutput = "cba";
    };
    extraAttrs = {
      cargoFlags = "--bin util-linux";
      buildDeps = [pkg-config buildLlvm];
      runtimeDeps = [util-linux];
      LIBCLANG_PATH = "${buildLlvm}/lib";
      preBuild = ''
        gcc_include=$("$CC" -print-file-name=include)
        export BINDGEN_EXTRA_CLANG_ARGS="-isystem $gcc_include -isystem ${glibc.dev}/include -isystem ${linux-headers}/include"
      '';
      postInstall = ''
        cargo tree --offline --depth 1 --edges normal,build --format '{p}' --prefix none \
          | sed -n 's/^uu_\([^ ]*\) .*/\1/p' \
          | while read -r utility; do
              ln -s util-linux "$out/bin/$utility"
            done

        test -L "$out/bin/rev"
        test -L "$out/bin/uuidgen"
      '';
    };
  }
