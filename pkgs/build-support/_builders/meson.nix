##! pkgs/build-support/_builders/meson.nix — Meson package builder.
{
  lib,
  stdenv,
  resolvedBuildPackages,
  mkDerivation,
  common,
}: let
  inherit (common) joinFlags mkUnpackPhase addBuilderOverrides;

  mesonSpecificAttrs = [
    "mesonFlags"
    "mesonBuildType"
    "mesonLibdir"
    "buildDir"
    "sourceRoot"
    "postUnpack"
    "extraBuildDeps"
    "doCheck"
    "doCrossCheck"
    "checkPhase"
    "mesonTestFlags"
  ];

  mkMesonPackage = args: let
    mesonBuildType = args.mesonBuildType or "release";
    mesonLibdir = args.mesonLibdir or "lib";
    buildDir = args.buildDir or "build";
    checkPhase = args.checkPhase or null;
    doCheck = args.doCheck or (checkPhase != null);
    doCrossCheck = args.doCrossCheck or false;
    mesonTestFlags = joinFlags (args.mesonTestFlags or []);
    mesonFlagsStr = joinFlags (args.mesonFlags or []);
    mesonSitePackages = "${resolvedBuildPackages.meson}/lib/python3/site-packages";
    configureCommand = builtins.concatStringsSep " " (
      [
        "PYTHONPATH=\"${mesonSitePackages}''\${PYTHONPATH:+:\$PYTHONPATH}\""
        "meson setup ${buildDir}"
        "$mesonFlags"
        "--prefix=\"$out\""
      ]
      ++ lib.optional (mesonLibdir != null) "--libdir=${mesonLibdir}"
      ++ lib.optional (mesonBuildType != null) "--buildtype=${mesonBuildType}"
    );
    mesonPhases =
      [
        (mkUnpackPhase {
          sourceRoot = args.sourceRoot or null;
          postUnpack = args.postUnpack or "";
        })
        {
          name = "configure";
          script = ''
            ${configureCommand}
          '';
        }
        {
          name = "build";
          script = ''
            PYTHONPATH="${mesonSitePackages}''${PYTHONPATH:+:$PYTHONPATH}" \
              ninja -C ${buildDir} -j"$NIX_BUILD_CORES"
          '';
        }
      ]
      ++ lib.optional (doCheck && (!stdenv.isCross || doCrossCheck)) {
        name = "check";
        script =
          if checkPhase != null
          then ''
            export PYTHONPATH="${mesonSitePackages}''${PYTHONPATH:+:$PYTHONPATH}"
            ${checkPhase}
          ''
          else ''
            PYTHONPATH="${mesonSitePackages}''${PYTHONPATH:+:$PYTHONPATH}" \
              meson test -C ${buildDir} --print-errorlogs${lib.optionalString (mesonTestFlags != "") " ${mesonTestFlags}"}
          '';
      }
      ++ [
        {
          name = "install";
          script = ''
            PYTHONPATH="${mesonSitePackages}''${PYTHONPATH:+:$PYTHONPATH}" \
              meson install -C ${buildDir}
          '';
        }
      ];
    restArgs = removeAttrs args mesonSpecificAttrs;
  in
    addBuilderOverrides mkMesonPackage args (
      mkDerivation (
        restArgs
        // {
          buildDeps =
            [
              resolvedBuildPackages.meson
              resolvedBuildPackages.ninja
              resolvedBuildPackages.pkg-config
              resolvedBuildPackages.python3
            ]
            ++ (args.extraBuildDeps or [])
            ++ (args.buildDeps or []);
          mesonFlags = mesonFlagsStr;
          phases = args.phases or mesonPhases;
        }
      )
    );
in {
  inherit mkMesonPackage;
}
