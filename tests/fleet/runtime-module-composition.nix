##! Exercises ordinary native package modules, reload, and durable recovery.
{
  lib,
  mkSystem,
  pkgs,
  qualificationImage ? false,
  forwardObserverToCrucible ? false,
  extraRuntimeModules ? [],
  extraHostModule ? "",
  additionalClosures ? [],
  ...
}: let
  advisoryReport = import ./_runtime-advisory-report.nix {inherit pkgs;};
  observer = import ./_ability-execution-observer.nix {
    inherit lib pkgs;
    forwardToCrucible = forwardObserverToCrucible;
  };
  extraSource = builtins.toFile "runtime-module-extra-policy.nix" ''
    { lib, ... }: {
      ${extraHostModule}
    }
  '';
  selectedFixture = import ./_native-fixture-selection.nix {inherit lib;} {
    inherit runtimeSystem;
    scenarioSources = [observer.source] ++ lib.optional (extraHostModule != "") extraSource;
  };
  runtimeSystem = mkSystem ([
      ../../systems/server-test.nix
      {
        aos.packages = {
          aos-runtime-advisory-report = {
            package = advisoryReport;
            bundle = true;
          };
          nginx = {
            package = pkgs.nginx;
            bundle = true;
          };
          envoy = {
            package = pkgs.envoy;
            bundle = true;
          };
          k3s-worker = {
            package = pkgs.k3s-worker;
            bundle = true;
          };
          aos-ability-boundary-observer = {
            package = observer.package;
            bundle = true;
          };
        };
      }
    ]
    ++ extraRuntimeModules
    ++ [
      {
        aos.activation.stages.host.configuration = selectedFixture.sources;
      }
    ]);
  payloads = [pkgs.nginx pkgs.envoy pkgs.k3s-worker observer.package advisoryReport];
  companions = lib.concatMap (package: [package.deploymentArtifact package.documentationArtifact]) payloads;
in {
  name = "runtime-module-composition";
  timeout = 2400;
  bootTimeout = 600;
  systemReadyTimeout = 0;
  qualification =
    selectedFixture.qualification
    // {
      extraClosures =
        selectedFixture.qualification.extraClosures
        ++ payloads
        ++ companions
        ++ additionalClosures
        ++ [
          pkgs.aos.testSupport
          pkgs.coreutils
          pkgs.curl
          pkgs.grep
          pkgs.jq
          pkgs.nix
          pkgs.python3
          pkgs.util-linux
        ];
    };
  machines.runtime = {
    system = runtimeSystem;
    memoryMiB = 4096;
    varSizeMiB = 4096;
    extraClosures =
      payloads
      ++ companions
      ++ additionalClosures
      ++ [
        pkgs.aos
        pkgs.aos.apm
        pkgs.coreutils
        pkgs.curl
        pkgs.grep
        pkgs.jq
        pkgs.nix
        pkgs.python3
        pkgs.util-linux
      ];
    packages = ["aos-test-agent" "envoy" "k3s-worker"];
    metadata."host.nix" = ''
      { lib, ... }: {
        ${observer.hostModule}
        ${extraHostModule}
        aos.networking.hostName = "runtime-modules";
      }
    '';
  };
  testScript =
    (import ./_native-document-transport.nix {inherit pkgs;})
    +
    # python
    ''
      APM = ${
        if qualificationImage
        then ''runtime.guest_tool("apm")''
        else builtins.toJSON "${pkgs.aos.apm}/bin/apm"
      }
      AOS = ${
        if qualificationImage
        then ''runtime.guest_tool("aos")''
        else builtins.toJSON "${pkgs.aos}/bin/aos"
      }
      BOUNDARY_ROOT = ${builtins.toJSON observer.settings.stateRoot}
      COREUTILS = ${builtins.toJSON "${pkgs.coreutils}/bin"}
      CURL = ${builtins.toJSON "${pkgs.curl}/bin/curl"}
      EXTRA_MODULE = ${builtins.toJSON extraHostModule}
      GREP = ${builtins.toJSON "${pkgs.grep}/bin/grep"}
      JQ = ${builtins.toJSON "${pkgs.jq}/bin/jq"}
      NIX_STORE = ${builtins.toJSON "${pkgs.nix}/bin/nix-store"}
      OBSERVER_CONTROLLER = ${builtins.toJSON "${observer.controller}/bin/aos-ability-boundary-controller"}
      PAYLOADS = ${builtins.toJSON {
        nginx = toString pkgs.nginx;
        envoy = toString pkgs.envoy;
      }}
      SYSTEMCTL = ${builtins.toJSON "${pkgs.systemd}/bin/systemctl"}
      SYSTEMD_RUN = ${builtins.toJSON "${pkgs.systemd}/bin/systemd-run"}
    ''
    + builtins.readFile ./_guest_fs_common.py
    + "\n"
    + builtins.readFile ./_runtime-module-composition.py;
}
