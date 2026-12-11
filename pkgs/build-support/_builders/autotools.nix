##! pkgs/build-support/_builders/autotools.nix — Autotools package builder.
{
  lib,
  stdenv,
  resolvedBuildPackages,
  mkDerivation,
  common,
}: let
  inherit (common) joinFlags mkUnpackPhase addBuilderOverrides;

  autotoolsSpecificAttrs = [
    "configureFlags"
    "configureScript"
    "autoreconf"
    "makeFlags"
    "buildFlags"
    "installFlags"
    "installTargets"
    "sourceRoot"
    "postUnpack"
    "unpackCmd"
    "extraBuildDeps"
    "doBuild"
    "doCheck"
    "doCrossCheck"
    "checkTarget"
    "checkFlags"
    "checkPhase"
    "dontDisableStatic"
    "env"
  ];

  mkAutotoolsPackage = args: let
    configureScript = args.configureScript or "./configure";
    autoreconf = args.autoreconf or false;
    dontDisableStatic = args.dontDisableStatic or false;
    configureFlagsStr = joinFlags (args.configureFlags or []);
    makeFlagsStr = joinFlags (args.makeFlags or []);
    buildFlagsStr = joinFlags (args.buildFlags or []);
    installFlagsStr = joinFlags (args.installFlags or []);
    installTargetsStr = joinFlags (args.installTargets or "install");
    doBuild = args.doBuild or true;
    checkPhase = args.checkPhase or null;
    doCheck = args.doCheck or (checkPhase != null);
    doCrossCheck = args.doCrossCheck or false;
    checkTarget = args.checkTarget or "check";
    checkFlagsStr = joinFlags (args.checkFlags or []);
    unpackCmd = args.unpackCmd or null;
    sourceRoot = args.sourceRoot or null;
    postUnpack = args.postUnpack or "";

    autotoolsUnpackPhase =
      if unpackCmd == null
      then mkUnpackPhase {inherit sourceRoot postUnpack;}
      else {
        name = "unpack";
        script =
          ''
            ${unpackCmd}
          ''
          + (
            if sourceRoot != null
            then ''
              cd ${sourceRoot}
            ''
            else ''
              if [ -d source ]; then
                cd source
              else
                ndirs=$(ls -d */ 2>/dev/null | wc -l)
                if [ "$ndirs" -eq 1 ]; then
                  cd "$(ls -d */)"
                fi
              fi
            ''
          )
          + lib.optionalString (postUnpack != "") "\n${postUnpack}\n";
      };

    configureCommand = builtins.concatStringsSep " " (
      [
        ''"''${CONFIG_SHELL:-${stdenv.shell}}"''
        configureScript
        "$configureFlags"
        ''--prefix="$out"''
      ]
      ++ lib.optional (!dontDisableStatic) "--disable-static"
      ++ lib.optional (configureFlagsStr != "") configureFlagsStr
    );

    autotoolsPhases =
      [
        autotoolsUnpackPhase
        {
          name = "configure";
          script = ''
            ${lib.optionalString autoreconf "autoreconf -fi\n"}${configureCommand}
          '';
        }
      ]
      ++ lib.optional doBuild {
        name = "build";
        script = ''
          make -j"$NIX_BUILD_CORES"${lib.optionalString (makeFlagsStr != "") " ${makeFlagsStr}"}${lib.optionalString (buildFlagsStr != "") " ${buildFlagsStr}"}
        '';
      }
      ++ lib.optional (doCheck && (!stdenv.isCross || doCrossCheck)) {
        name = "check";
        script =
          if checkPhase != null
          then checkPhase
          else ''
            make ${checkTarget}${lib.optionalString (makeFlagsStr != "") " ${makeFlagsStr}"}${lib.optionalString (checkFlagsStr != "") " ${checkFlagsStr}"}
          '';
      }
      ++ [
        {
          name = "install";
          script = ''
            make ${installTargetsStr}${lib.optionalString (makeFlagsStr != "") " ${makeFlagsStr}"}${lib.optionalString (installFlagsStr != "") " ${installFlagsStr}"}
          '';
        }
      ];

    restArgs = removeAttrs args autotoolsSpecificAttrs;
  in
    addBuilderOverrides mkAutotoolsPackage args (
      mkDerivation (
        restArgs
        // (args.env or {})
        // {
          buildDeps =
            [resolvedBuildPackages.gnumake]
            ++ lib.optionals autoreconf [
              resolvedBuildPackages.autoconf
              resolvedBuildPackages.automake
              resolvedBuildPackages.libtool
            ]
            ++ (args.extraBuildDeps or [])
            ++ (args.buildDeps or []);
          phases = args.phases or autotoolsPhases;
        }
      )
    );
in {
  inherit mkAutotoolsPackage;
}
