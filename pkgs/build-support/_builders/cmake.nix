##! pkgs/build-support/_builders/cmake.nix — CMake package builder.
{
  lib,
  stdenv,
  resolvedBuildPackages,
  mkDerivation,
  common,
}: let
  inherit (common) joinFlags mkUnpackPhase addBuilderOverrides;

  cmakeSpecificAttrs = [
    "cmakeFlags"
    "cmakeConfigureFlags"
    "cmakeGenerator"
    "cmakeBuildType"
    "cmakeInstallLibdir"
    "sourceDir"
    "buildDir"
    "sourceRoot"
    "postUnpack"
    "unpackCmd"
    "extraBuildDeps"
    "doBuild"
    "doCheck"
    "doCrossCheck"
    "checkPhase"
    "ctestFlags"
  ];

  mkCmakePackage = args: let
    cmakeGenerator = args.cmakeGenerator or null;
    cmakeBuildType = args.cmakeBuildType or "Release";
    cmakeInstallLibdir = args.cmakeInstallLibdir or "lib";
    sourceDir = args.sourceDir or ".";
    buildDir = args.buildDir or "build";
    doBuild = args.doBuild or true;
    checkPhase = args.checkPhase or null;
    doCheck = args.doCheck or (checkPhase != null);
    doCrossCheck = args.doCrossCheck or false;
    ctestFlags = joinFlags (args.ctestFlags or []);
    cmakeFlagsStr = joinFlags (args.cmakeFlags or []);
    cmakeConfigureFlagsStr = joinFlags (args.cmakeConfigureFlags or []);
    generatorDep =
      if cmakeGenerator == "Ninja"
      then resolvedBuildPackages.ninja
      else resolvedBuildPackages.gnumake;
    configureCommand = builtins.concatStringsSep " " (
      [
        "cmake"
        "-S"
        sourceDir
        "-B"
        buildDir
      ]
      ++ lib.optionals (cmakeGenerator != null) ["-G" (lib.escapeShellArg cmakeGenerator)]
      ++ [
        "-DCMAKE_INSTALL_PREFIX=\"$out\""
      ]
      ++ lib.optional (cmakeInstallLibdir != null) "-DCMAKE_INSTALL_LIBDIR=${cmakeInstallLibdir}"
      ++ lib.optional (cmakeBuildType != null) "-DCMAKE_BUILD_TYPE=${cmakeBuildType}"
      ++ ["$cmakeFlags"]
      ++ lib.optional (cmakeConfigureFlagsStr != "") cmakeConfigureFlagsStr
    );
    cmakePhases =
      [
        (mkUnpackPhase {
          sourceRoot = args.sourceRoot or null;
          postUnpack = args.postUnpack or "";
          unpackCmd = args.unpackCmd or null;
        })
        {
          name = "configure";
          script = ''
            ${configureCommand}
          '';
        }
      ]
      ++ lib.optional doBuild {
        name = "build";
        script = ''
          cmake --build ${buildDir} --parallel "$NIX_BUILD_CORES"
        '';
      }
      ++ lib.optional (doCheck && (!stdenv.isCross || doCrossCheck)) {
        name = "check";
        script =
          if checkPhase != null
          then checkPhase
          else ''
            ctest --test-dir ${buildDir} --output-on-failure${lib.optionalString (ctestFlags != "") " ${ctestFlags}"}
          '';
      }
      ++ [
        {
          name = "install";
          script = ''
            cmake --install ${buildDir}
          '';
        }
      ];
    restArgs = removeAttrs args cmakeSpecificAttrs;
  in
    addBuilderOverrides mkCmakePackage args (
      mkDerivation (
        restArgs
        // {
          buildDeps =
            [resolvedBuildPackages.cmake generatorDep]
            ++ (args.extraBuildDeps or [])
            ++ (args.buildDeps or []);
          cmakeFlags = cmakeFlagsStr;
          phases = args.phases or cmakePhases;
        }
      )
    );
in {
  inherit mkCmakePackage;
}
