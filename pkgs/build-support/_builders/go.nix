##! pkgs/build-support/_builders/go.nix — Go package builder and module fetcher.
{
  lib,
  stdenv,
  resolvedBuildPackages,
  mkDerivation,
  bootstrapTools,
  phases,
  isToolchainName,
  sharedGoCacheDir,
  common,
}: let
  inherit (common) addBuilderOverrides appendEvidenceSources;

  fetchGoModules = args:
    lib.fetchGoModules (
      args
      // {
        go = resolvedBuildPackages.go;
        inherit bootstrapTools;
        extraPaths = [
          stdenv.coreutils
          stdenv.tar
          stdenv.gzip
          stdenv.bash
        ];
      }
    );

  goSpecificAttrs = [
    "goModules"
    "goPackage"
    "goOutput"
    "goTargets"
    "goEnv"
    "cgoEnabled"
    "ldflags"
    "tags"
    "doCheck"
    "goTestFlags"
    "doParallelCheck"
    "sourceRoot"
    "postUnpack"
  ];

  mkGoPackage = args: let
    sharedGoBuild =
      sharedGoCacheDir
      != null
      && (args.sharedBuildCache or true)
      && !isToolchainName (args.pname or args.name or "");
    goArgs =
      builtins.intersectAttrs (builtins.listToAttrs (
        map (n: {
          name = n;
          value = true;
        })
        goSpecificAttrs
      ))
      args;
    goTargetModules =
      lib.concatMap (target: lib.optional ((target.goModules or null) != null) target.goModules)
      (args.goTargets or []);
    goArgsWithDefaults =
      goArgs
      // lib.optionalAttrs ((args.goTargets or null) == null) {
        goOutput = args.goOutput or args.pname or (throw "mkGoPackage: goOutput or pname required");
      };
    restArgs = removeAttrs args goSpecificAttrs;
  in
    addBuilderOverrides mkGoPackage args (
      mkDerivation (
        restArgs
        // lib.optionalAttrs sharedGoBuild {
          GOCACHE = sharedGoCacheDir;
        }
        // {
          buildDeps = [resolvedBuildPackages.go] ++ (args.buildDeps or []);
          phases = phases.goPhases goArgsWithDefaults;
          passthru = appendEvidenceSources (args.passthru or {}) (
            [args.src]
            ++ lib.optional ((args.goModules or null) != null) args.goModules
            ++ goTargetModules
          );
          disallowedReferences = args.disallowedReferences or [resolvedBuildPackages.go];
        }
      )
    );
in {
  inherit fetchGoModules mkGoPackage;
}
