##! Shared production-registry and HTTP fixtures for native ability activation.
{
  lib,
  mkSystem,
  pkgs,
  guestTools ? false,
  effectQualification ? false,
  providerStateQualification ? false,
}: let
  packageSet = import ../abilities/reference-nginx/package.nix {
    inherit (pkgs) bash coreutils mkDerivation nginx python3 service-management;
  };

  orderedPackages = [
    {
      name = "ability-reference-nginx-consumer";
      package = packageSet.consumer;
    }
    {
      name = "ability-reference-nginx-backend-consumer";
      package = packageSet.backend-consumer;
    }
    {
      name = "ability-reference-http-backend-registry";
      package = packageSet.backend-registry;
    }
    {
      name = "ability-reference-runtime-services";
      package = packageSet.runtime-services;
    }
    {
      name = pkgs.nginx.pname;
      package = pkgs.nginx;
    }
    {
      name = pkgs.aos.pname;
      package = pkgs.aos;
    }
    {
      name = pkgs.systemd.pname;
      package = pkgs.systemd;
    }
  ];

  packageRoots = lib.concatMap (entry: [entry.package entry.package.deploymentArtifact entry.package.documentationArtifact]) orderedPackages;

  runtimeModules = [
    ../../systems/server-test.nix
    ./_reference-native-configuration.nix
    {
      environment.systemPackages = [pkgs.openssl];
      aos.packages = lib.listToAttrs (map (entry: {
          inherit (entry) name;
          value = {
            package = entry.package;
            bundle = true;
          };
        })
        orderedPackages);
    }
  ];
  selectedFixture = import ./_native-fixture-selection.nix {inherit lib;} {
    inherit runtimeSystem;
    scenarioSources = [./_reference-native-configuration.nix];
  };
  runtimeSystem = mkSystem (runtimeModules
    ++ [
      {
        aos.activation.stages.host.configuration = selectedFixture.sources;
      }
    ]);
  qualificationExtraClosures =
    packageRoots
    ++ [
      pkgs.aos.testSupport
      pkgs.coreutils
      pkgs.curl
      pkgs.findutils
      pkgs.gawk
      pkgs.git
      pkgs.grep
      pkgs.jq
      pkgs.nginx
      pkgs.nix
      pkgs.openssl
      pkgs.python3
      pkgs.util-linux
    ];
  qualificationCandidateRuntimeCompanions = selectedFixture.qualification.candidateRuntimeCompanions;
in {
  inherit
    orderedPackages
    packageRoots
    packageSet
    qualificationExtraClosures
    qualificationCandidateRuntimeCompanions
    runtimeModules
    runtimeSystem
    ;

  qualificationSelectedEvaluation = selectedFixture.qualification.selectedEvaluation;

  extraClosures =
    if guestTools
    then qualificationExtraClosures
    else
      qualificationExtraClosures
      ++ [
        pkgs.aos
        pkgs.aos.apm
        pkgs.aos.apr
      ];

  testPrelude =
    (import ./_native-document-transport.nix {inherit pkgs;})
    +
    # python
    ''
      AOS = ${
        if guestTools
        then ''runtime.guest_tool("aos")''
        else builtins.toJSON "${pkgs.aos}/bin/aos"
      }
      APM = ${
        if guestTools
        then ''runtime.guest_tool("apm")''
        else builtins.toJSON "${pkgs.aos.apm}/bin/apm"
      }
      APR = ${
        if guestTools
        then ''runtime.guest_tool("apr")''
        else builtins.toJSON "${pkgs.aos.apr}/bin/apr"
      }
      COREUTILS = ${builtins.toJSON "${pkgs.coreutils}/bin"}
      CURL = ${builtins.toJSON "${pkgs.curl}/bin/curl"}
      FIXTURE = ${builtins.toJSON "${pkgs.aos.testSupport}/bin/aos-release-fleet-fixture"}
      FIND = ${builtins.toJSON "${pkgs.findutils}/bin/find"}
      GIT = ${builtins.toJSON "${pkgs.git}/bin/git"}
      GREP = ${builtins.toJSON "${pkgs.grep}/bin/grep"}
      JQ = ${builtins.toJSON "${pkgs.jq}/bin/jq"}
      NIX_BIN = ${builtins.toJSON "${pkgs.nix}/bin"}
      NIX_INSTANTIATE = ${builtins.toJSON "${pkgs.nix}/bin/nix-instantiate"}
      OPENSSL = ${builtins.toJSON "${pkgs.openssl}/bin/openssl"}
      PRLIMIT = ${builtins.toJSON "${pkgs.util-linux}/bin/prlimit"}
      PYTHON = ${builtins.toJSON "${pkgs.python3}/bin/python3"}
      REFERENCE_BUNDLE = ${builtins.toJSON "${runtimeSystem.config.system.build.hostDeploymentBundle}"}
    ''
    + builtins.readFile ./_guest_fs_common.py
    + "\n"
    + builtins.readFile ./_ability-runtime-reference.py
    + "\n";
}
