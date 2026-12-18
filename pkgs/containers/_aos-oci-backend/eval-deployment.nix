##! Shared pure deployment evaluator for AOS OCI containers and local sandboxes.
##!
##! Evaluates package modules and operator configuration modules through the
##! exact same `lib.build.evaluationInput` and `lib.evalPackageModules` pipeline
##! used across bare-metal, OCI container, and sandbox targets, and optionally
##! materializes the authenticated `deployment-bundle.nix` artifact.
{
  lib,
  pkgs,
  packages,
  packageArtifacts ? lib.packageModules.payloads packages,
  configuration ? [],
  evaluatedConfiguration ? configuration,
  operatorModules ? [],
  runtimeConfiguration ? [],
  scope ? ["profile" "/var/lib/profiles/per-user/root"],
  osRelease ? {
    name = "aos";
    version = "0.1.0";
  },
  system ? pkgs.stdenv.hostPlatform.system,
  evaluationInput ? null,
  withProfileRecords ? true,
  buildBundle ? true,
}: let
  preparedInput =
    if evaluationInput != null
    then evaluationInput
    else
      lib.build.evaluationInput {
        inherit
          lib
          pkgs
          packages
          packageArtifacts
          scope
          configuration
          runtimeConfiguration
          osRelease
          system
          ;
      };

  evaluatedDeployment = lib.evalPackageModules {
    inherit osRelease scope packageArtifacts packages;
    enforceOsRequirements = true;
    operatorModules = operatorModules ++ evaluatedConfiguration;
    runtimeModules = runtimeConfiguration;
    evaluationInput = preparedInput;
    evaluationInputs = [lib.packageModuleLibrary preparedInput];
  };

  deploymentBundle =
    if buildBundle
    then
      (import ./deployment-bundle.nix) {
        inherit
          lib
          pkgs
          packages
          packageArtifacts
          scope
          osRelease
          configuration
          runtimeConfiguration
          system
          withProfileRecords
          ;
        evaluationInput = preparedInput;
        graph = evaluatedDeployment._withoutProvenance evaluatedDeployment.config.aos.activation.graph;
        retire = evaluatedDeployment.config.aos.activation.retire;
      }
    else null;
in {
  inherit preparedInput evaluatedDeployment deploymentBundle;
}
