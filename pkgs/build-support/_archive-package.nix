##! pkgs/build-support/_archive-package.nix — Shared builder for unpack-and-install and custom-script archive packages.
{
  lib,
  mkDerivation,
  stdenv ? null,
}: let
  common = import ./_builders/_common.nix {inherit lib;};
  inherit (common) mkUnpackPhase addBuilderOverrides;

  archiveSpecificAttrs = [
    "sourceRoot"
    "postUnpack"
    "unpackCmd"
    "patchPhase"
    "generatePhase"
    "buildPhase"
    "checkPhase"
    "doCheck"
    "doCrossCheck"
    "checkAfterInstall"
    "installPhase"
    "extraBuildDeps"
  ];

  mkArchivePackage = args: let
    patchPhase = args.patchPhase or null;
    postPatch = args.postPatch or "";
    generatePhase = args.generatePhase or null;
    buildPhase = args.buildPhase or null;
    checkPhase = args.checkPhase or null;
    installPhase = args.installPhase or null;
    doCheck = args.doCheck or (checkPhase != null);
    doCrossCheck = args.doCrossCheck or false;
    checkAfterInstall = args.checkAfterInstall or false;
    isCross = stdenv != null && (stdenv.isCross or false);
    runCheck = doCheck && checkPhase != null && (!isCross || doCrossCheck);
    checkPhaseEntry = {
      name = "check";
      script = checkPhase;
    };

    archivePhases =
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
      ++ lib.optional (generatePhase != null) {
        name = "generate";
        script = generatePhase;
      }
      ++ lib.optional (buildPhase != null) {
        name = "build";
        script = buildPhase;
      }
      ++ lib.optional (runCheck && !checkAfterInstall) checkPhaseEntry
      ++ lib.optional (installPhase != null) {
        name = "install";
        script = installPhase;
      }
      ++ lib.optional (runCheck && checkAfterInstall) checkPhaseEntry;

    # When `patchPhase` is omitted, keep `postPatch` on `restArgs` so
    # `mkDerivation` inserts its standard patch phase (including `patches`).
    restArgs = removeAttrs args (
      archiveSpecificAttrs
      ++ lib.optional (patchPhase != null) "postPatch"
    );
  in
    addBuilderOverrides mkArchivePackage args (
      mkDerivation (
        restArgs
        // {
          buildDeps = (args.extraBuildDeps or []) ++ (args.buildDeps or []);
          phases = args.phases or archivePhases;
        }
      )
    );
in
  mkArchivePackage
