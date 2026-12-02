##! Extends native Linux Bazel toolchains with a Linux cross-compilation target.
{
  pkgs,
  lib,
}: {
  crossPkgs,
  nativeToolchains ? pkgs.mkAosBazelToolchains {},
  crossRustBuildTool ? crossPkgs.rust.passthru.buildTool,
  crossCc ? crossPkgs.stdenv.cc,
  crossGcc ? crossPkgs.stdenv.gcc,
  crossBinutils ? crossPkgs.stdenv.binutils,
  crossGlibc ? crossPkgs.stdenv.glibc,
  crossGccRuntime ? crossPkgs.gcc-libs,
  extraHeaderRoots ? [],
  identity ? "cross-${crossPkgs.stdenv.hostPlatform.system}",
}: let
  hostPlatform = pkgs.stdenv.hostPlatform;
  targetPlatform = crossPkgs.stdenv.hostPlatform;
  hostTriple = hostPlatform.config;
  targetTriple = targetPlatform.config;
  cpuOf = platform:
    if platform.isx86_64
    then "x86_64"
    else if platform.isAarch64
    then "aarch64"
    else throw "mkAosBazelCrossToolchains: unsupported CPU for '${platform.system}'";
  hostCpu = cpuOf hostPlatform;
  targetCpu = cpuOf targetPlatform;
  crossIncludeDirectories =
    [
      "${crossGlibc.dev}/include"
      "${crossGcc}/lib/gcc/${targetTriple}/${crossGcc.version}/include"
      "${crossGcc}/lib/gcc/${targetTriple}/${crossGcc.version}/include-fixed"
      "${crossGcc}/include/c++/${crossGcc.version}"
      "${crossGcc}/include/c++/${crossGcc.version}/${targetTriple}"
      "${crossGcc}/${targetTriple}/include/c++/${crossGcc.version}"
      "${crossGcc}/${targetTriple}/include/c++/${crossGcc.version}/${targetTriple}"
    ]
    ++ map (root: "${root}/include") extraHeaderRoots;
  crossTools = {
    gcc = "${crossCc}/bin/cc";
    cpp = "${crossCc}/bin/cc";
    ld = "${crossCc}/bin/cc";
    ar = "${crossBinutils}/bin/${targetTriple}-ar";
    nm = "${crossBinutils}/bin/${targetTriple}-nm";
    objcopy = "${crossBinutils}/bin/${targetTriple}-objcopy";
    objdump = "${crossBinutils}/bin/${targetTriple}-objdump";
    strip = "${crossBinutils}/bin/${targetTriple}-strip";
    dwp = "${crossBinutils}/bin/${targetTriple}-dwp";
    gcov = "${crossGcc}/bin/${targetTriple}-gcov";
  };
  crossFragment =
    builtins.replaceStrings
    [
      "@HOST_TRIPLE@"
      "@HOST_CPU@"
      "@TARGET_TRIPLE@"
      "@TARGET_CPU@"
      "@RUST_VERSION@"
      "@CROSS_GCC_RUNTIME@"
      "@CROSS_INCLUDE_DIRECTORIES@"
      "@CROSS_TOOL_PATHS@"
    ]
    [
      hostTriple
      hostCpu
      targetTriple
      targetCpu
      pkgs.rust.version
      (toString crossGccRuntime)
      (builtins.toJSON crossIncludeDirectories)
      (builtins.toJSON crossTools)
    ]
    (builtins.readFile ../../../tools/bazel/toolchains/BUILD.cross-toolchains.bazel);
in
  if pkgs.stdenv.isCross || !hostPlatform.isLinux
  then throw "mkAosBazelCrossToolchains: requires a native Linux build host"
  else if !crossPkgs.stdenv.isCross || !targetPlatform.isLinux || targetTriple == hostTriple
  then throw "mkAosBazelCrossToolchains: crossPkgs must target a distinct Linux architecture"
  else
    pkgs.mkDerivation {
      pname = "aos-bazel-cross-toolchains-${targetCpu}";
      version = "1";
      src = null;
      sharedBuildCache = false;
      buildDeps = [pkgs.jq];
      outputChecks.out = {};
      exportReferencesGraph.compilers =
        [
          nativeToolchains
          crossRustBuildTool
          crossCc
          crossGcc
          crossBinutils
          crossGlibc
          crossGlibc.dev
          crossGccRuntime
        ]
        ++ extraHeaderRoots;
      dontStrip = true;
      dontPatchELF = true;
      dontNukeRefs = true;
      phases = [
        {
          name = "install";
          script = ''
            mkdir -p "$out/lib/rustlib" "$out/cross"
            for entry in ${nativeToolchains}/*; do
              name="''${entry##*/}"
              case "$name" in
                BUILD.bazel|lib|nix-support) ;;
                *) ln -s "$entry" "$out/$name" ;;
              esac
            done

            for entry in ${nativeToolchains}/lib/*; do
              name="''${entry##*/}"
              case "$name" in
                rustlib) ;;
                *) ln -s "$entry" "$out/lib/$name" ;;
              esac
            done

            for entry in ${nativeToolchains}/lib/rustlib/*; do
              name="''${entry##*/}"
              ln -s "$entry" "$out/lib/rustlib/$name"
            done
            ln -s ${crossRustBuildTool}/lib/rustlib/${targetTriple} "$out/lib/rustlib/${targetTriple}"

            ln -s ${crossCc} "$out/cross/cc"
            ln -s ${crossGcc} "$out/cross/gcc"
            ln -s ${crossBinutils} "$out/cross/binutils"
            ln -s ${crossGlibc} "$out/cross/sysroot"
            ln -s ${crossGlibc.dev} "$out/cross/sysroot-dev"
            ln -s ${crossGccRuntime} "$out/cross/gcc-runtime"

            jq -cS --arg identity ${lib.escapeShellArg identity} \
              '{schema: 1, identity: $identity, closure: [.compilers[] | {path, narHash}] | sort_by(.path)}' \
              "$NIX_ATTRS_JSON_FILE" > "$out/cross/closure.json"

            cp ${nativeToolchains}/BUILD.bazel "$out/BUILD.bazel"
            chmod u+w "$out/BUILD.bazel"
            cat >> "$out/BUILD.bazel" <<'BUILD'
            ${crossFragment}
            BUILD
          '';
        }
      ];
    }
