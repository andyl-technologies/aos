##! Checks native operator recovery across an actual unclean QEMU power cut.
{
  lib,
  mkSystem,
  pkgs,
  qualificationImage ? false,
  forwardObserverToCrucible ? false,
  extraRuntimeModules ? [],
  extraHostModule ? "",
  additionalClosures ? [],
}: let
  fixture = import ./_ability-runtime-reference.nix {
    inherit lib mkSystem pkgs;
    guestTools = qualificationImage;
  };
  observer = import ./_ability-execution-observer.nix {
    inherit lib pkgs;
    forwardToCrucible = forwardObserverToCrucible;
  };
  source = builtins.path {
    path = ./_native-reference-filesystem-configuration.nix;
    name = "native-power-loss-source.nix";
  };
  referenceSource = builtins.path {
    path = ./_reference-native-configuration.nix;
    name = "native-power-reference.nix";
  };
  observerSource = builtins.toFile "native-power-observer.nix" ''
    { ... }: { ${observer.hostModule} }
  '';
  runtimeSystem = mkSystem (fixture.runtimeModules
    ++ [observer.module]
    ++ extraRuntimeModules
    ++ [
      {
        aos.activation.stages.host.configuration = [referenceSource source observerSource];
      }
    ]);
in {
  name = "ability-native-power-loss";
  timeout = 3600;
  bootTimeout = 600;
  machines.runtime = {
    system = runtimeSystem;
    # The authenticated bundle retains the exact stage source roots; fleet
    # closure inputs remain packages rather than raw source paths.
    extraClosures = fixture.extraClosures ++ additionalClosures ++ [runtimeSystem.config.system.build.hostDeploymentBundle];
    varSizeMiB = 16384;
    memoryMiB = 4096;
  };
  # This physical recovery check is separate from domain matrix qualification.
  # Its journal and substrate facts do not substitute for other scenarios.
  testScript =
    fixture.testPrelude
    + ''
      SYSTEMCTL = ${builtins.toJSON "${pkgs.systemd}/bin/systemctl"}
      SYSTEMD_RUN = ${builtins.toJSON "${pkgs.systemd}/bin/systemd-run"}
      OBSERVER_CONTROLLER = ${builtins.toJSON "${observer.controller}/bin/aos-ability-boundary-controller"}
      OBSERVER_HOST_MODULE = ${builtins.toJSON (observer.hostModule + extraHostModule)}
      NATIVE_ACTIVATION_EVIDENCE_MODEL_SRC = ${builtins.toJSON (builtins.readFile ./_native_activation_evidence_model.py)}
      NATIVE_ACTIVATION_EVIDENCE_SRC = ${builtins.toJSON (builtins.readFile ./native-activation-evidence.py)}
      NATIVE_ACTIVATION_FLIGHT_SRC = ${builtins.toJSON (builtins.readFile ./native-activation-flight.py)}
    ''
    + builtins.readFile ./_ability-native-power-loss.py;
}
