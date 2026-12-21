##! Pure evaluation check verifying native companion envelope coordinates across the release inventory.
##!
##! Ensures every package in `platformSupport.releaseDerivations` has matching
##! `deployment`, `documentation`, and `qualification` companion coordinates
##! (system, package name, version, output map, and `"out"` companion output
##! name) so coordinate mismatches fail in `checks.eval` before a release build.
{
  pkgs,
  lib,
}: let
  support = pkgs.platformSupport;
  hostSystem = pkgs.stdenv.hostPlatform.system;
  packageNames = pkgs.allPackageNames or pkgs.packageNames;
  releaseDerivations = support.releaseDerivations {
    system = hostSystem;
    packages = pkgs;
    names = packageNames;
  };

  checkPackage = entry: let
    pkg = pkgs.${entry.name};
    expectedVersion =
      if entry.publication != null
      then entry.publication.version
      else pkg.version or "0";
    expectedOutputs = builtins.listToAttrs (
      map (out: {
        name = out.name;
        value = out.store_path;
      })
      entry.outputs
    );
    deploymentErrors =
      if entry.deployment == null
      then []
      else
        lib.optional (entry.deployment.output != "out") "${entry.name}: deployment companion output is '${entry.deployment.output}', expected 'out'"
        ++ lib.optional (!(pkg ? deployment)) "${entry.name}: missing deployment envelope"
        ++ lib.optionals (pkg ? deployment) (
          lib.optional (pkg.deployment.system != hostSystem) "${entry.name}: deployment.system '${pkg.deployment.system}' != '${hostSystem}'"
          ++ lib.optional (pkg.deployment.package.name != entry.name) "${entry.name}: deployment.package.name '${pkg.deployment.package.name}' != '${entry.name}'"
          ++ lib.optional (pkg.deployment.package.version != expectedVersion) "${entry.name}: deployment.package.version '${pkg.deployment.package.version}' != '${expectedVersion}'"
          ++ lib.optional (pkg.deployment.package.outputs != expectedOutputs) "${entry.name}: deployment.package.outputs differs from release outputs"
        );
    outputDeploymentErrors =
      builtins.concatMap (
        out:
          if out.deployment == null
          then []
          else let
            view =
              if out.name == "out"
              then pkg
              else pkg.${out.name};
          in
            lib.optional (out.deployment.output != "out") "${entry.name}.${out.name}: deployment companion output is '${out.deployment.output}', expected 'out'"
            ++ lib.optional (!(view ? deployment)) "${entry.name}.${out.name}: missing deployment envelope"
            ++ lib.optionals (view ? deployment) (
              lib.optional (view.deployment.system != hostSystem) "${entry.name}.${out.name}: deployment.system '${view.deployment.system}' != '${hostSystem}'"
              ++ lib.optional (view.deployment.package.name != entry.name) "${entry.name}.${out.name}: deployment.package.name '${view.deployment.package.name}' != '${entry.name}'"
              ++ lib.optional (view.deployment.package.version != expectedVersion) "${entry.name}.${out.name}: deployment.package.version '${view.deployment.package.version}' != '${expectedVersion}'"
              ++ lib.optional (view.deployment.package.path != out.store_path) "${entry.name}.${out.name}: deployment.package.path differs from store_path"
              ++ lib.optional (view.deployment.package.outputs != expectedOutputs) "${entry.name}.${out.name}: deployment.package.outputs differs from release outputs"
            )
      )
      entry.outputs;
    documentationErrors =
      if entry.module_documentation == null
      then []
      else
        lib.optional (entry.module_documentation.output != "out") "${entry.name}: documentation companion output is '${entry.module_documentation.output}', expected 'out'"
        ++ lib.optional (!(pkg ? documentation)) "${entry.name}: missing documentation attribute"
        ++ lib.optionals (pkg ? documentation) (
          lib.optional (pkg.documentation.scope != ["package" entry.name]) "${entry.name}: documentation.scope differs from [\"package\" \"${entry.name}\"]"
        );
    qualificationErrors =
      if entry.qualification == null
      then []
      else
        lib.optional (entry.qualification.output != "out") "${entry.name}: qualification companion output is '${entry.qualification.output}', expected 'out'"
        ++ lib.optional (!(pkg ? qualificationDocument)) "${entry.name}: missing qualificationDocument attribute"
        ++ lib.optionals (pkg ? qualificationDocument) (
          lib.optional (pkg.qualificationDocument.package.name != entry.name) "${entry.name}: qualificationDocument.package.name '${pkg.qualificationDocument.package.name}' != '${entry.name}'"
          ++ lib.optional (pkg.qualificationDocument.package.version != expectedVersion) "${entry.name}: qualificationDocument.package.version '${pkg.qualificationDocument.package.version}' != '${expectedVersion}'"
        );
  in
    deploymentErrors ++ outputDeploymentErrors ++ documentationErrors ++ qualificationErrors;

  failures = builtins.concatMap checkPackage releaseDerivations.packages;
  checkedCount = builtins.length releaseDerivations.packages;
in
  if failures != []
  then throw ("native companion coordinate mismatches:\n  - " + lib.concatStringsSep "\n  - " failures)
  else
    pkgs.mkDerivation {
      pname = "native-companion-coordinates-check";
      version = "0";
      src = null;
      preferLocalBuild = true;
      allowSubstitutes = false;
      outputChecks = {};
      phases = [
        {
          name = "check";
          script = ''
            mkdir -p "$out"
            printf 'PASS %s packages on %s\n' '${toString checkedCount}' '${hostSystem}' > "$out/result"
          '';
        }
      ];
    }
