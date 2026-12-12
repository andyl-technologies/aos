##! pkgs/build-support/_make-package.nix — Shared builder for plain-Makefile packages.
{
  lib,
  mkDerivation,
  gnumake,
  stdenv ? null,
}: let
  common = import ./_builders/_common.nix {inherit lib;};
  inherit (common) joinFlags mkUnpackPhase addBuilderOverrides;

  makeSpecificAttrs = [
    "sourceRoot"
    "postUnpack"
    "unpackCmd"
    "patchPhase"
    "configurePhase"
    "makeDir"
    "makeFlags"
    "buildFlags"
    "buildTargets"
    "installFlags"
    "installTargets"
    "installPhase"
    "doCheck"
    "doCrossCheck"
    "checkAfterInstall"
    "checkTarget"
    "checkFlags"
    "checkPhase"
    "extraBuildDeps"
  ];

  mkMakePackage = args: let
    makeDir = args.makeDir or null;
    makeDirArg = lib.optionalString (makeDir != null) " -C ${makeDir}";
    makeFlagsStr = joinFlags (args.makeFlags or []);
    buildFlagsStr = joinFlags (args.buildFlags or []);
    buildTargetsStr = joinFlags (args.buildTargets or []);
    installFlagsStr = joinFlags (args.installFlags or []);
    installTargetsStr = joinFlags (args.installTargets or "install");
    installPhase = args.installPhase or null;
    patchPhase = args.patchPhase or null;
    postPatch = args.postPatch or "";
    configurePhase = args.configurePhase or null;
    checkPhase = args.checkPhase or null;
    doCheck = args.doCheck or (checkPhase != null);
    doCrossCheck = args.doCrossCheck or false;
    checkAfterInstall = args.checkAfterInstall or false;
    checkTargetStr = joinFlags (args.checkTarget or "check");
    checkFlagsStr = joinFlags (args.checkFlags or []);
    isCross = stdenv != null && (stdenv.isCross or false);
    runCheck = doCheck && (!isCross || doCrossCheck);
    checkPhaseEntry = {
      name = "check";
      script =
        if checkPhase != null
        then checkPhase
        else ''
          make${makeDirArg} ${checkTargetStr}${lib.optionalString (makeFlagsStr != "") " ${makeFlagsStr}"}${lib.optionalString (checkFlagsStr != "") " ${checkFlagsStr}"}
        '';
    };

    makePhases =
      [
        (mkUnpackPhase {
          sourceRoot = args.sourceRoot or null;
          postUnpack = args.postUnpack or "";
          unpackCmd = args.unpackCmd or null;
        })
      ]
      ++ lib.optional (patchPhase != null) {
        name = "patch";
        script =
          patchPhase
          + lib.optionalString (postPatch != "") "\n${postPatch}";
      }
      ++ lib.optional (configurePhase != null) {
        name = "configure";
        script = configurePhase;
      }
      ++ [
        {
          name = "build";
          script = ''
            make${makeDirArg} -j"$NIX_BUILD_CORES"${lib.optionalString (makeFlagsStr != "") " ${makeFlagsStr}"}${lib.optionalString (buildFlagsStr != "") " ${buildFlagsStr}"}${lib.optionalString (buildTargetsStr != "") " ${buildTargetsStr}"}
          '';
        }
      ]
      ++ lib.optional (runCheck && !checkAfterInstall) checkPhaseEntry
      ++ [
        {
          name = "install";
          script =
            if installPhase != null
            then installPhase
            else ''
              make${makeDirArg} ${installTargetsStr}${lib.optionalString (makeFlagsStr != "") " ${makeFlagsStr}"}${lib.optionalString (installFlagsStr != "") " ${installFlagsStr}"}
            '';
        }
      ]
      ++ lib.optional (runCheck && checkAfterInstall) checkPhaseEntry;

    # When `patchPhase` is omitted, keep `postPatch` on `restArgs` so
    # `mkDerivation` inserts its standard patch phase (including `patches`).
    restArgs = removeAttrs args (
      makeSpecificAttrs
      ++ lib.optional (patchPhase != null) "postPatch"
    );
  in
    addBuilderOverrides mkMakePackage args (
      mkDerivation (
        restArgs
        // {
          buildDeps =
            [gnumake]
            ++ (args.extraBuildDeps or [])
            ++ (args.buildDeps or []);
          phases = args.phases or makePhases;
        }
      )
    );
in
  mkMakePackage
