# tests/vm/hub-native-operations.nix -- Native aos-hub operator lifecycle.
#
# This check starts from an empty state directory and exercises the recovery
# and maintenance commands an operator uses around the long-running native Hub.
# It never enables development mode or demo seeding.
{
  lib ? pkgs.lib,
  testing,
  pkgs,
}: let
  publication = import ../fleet/_container-publication-project.nix {
    inherit lib pkgs;
    packages.grep = pkgs.grep;
  };

  jwtSecret = pkgs.writeTextFile {
    name = "hub-native-operations-jwt-secret";
    destination = "/value";
    text = "native-hub-vm-stable-jwt-secret-v1";
  };
  probeSigners = pkgs.writeTextFile {
    name = "hub-native-operations-probe-signers";
    destination = "/value";
    text = "[]";
  };
  routeKeys = pkgs.writeTextFile {
    name = "hub-native-operations-route-keys";
    destination = "/value";
    text = ''{"activeVersion":1,"keys":[{"version":1,"keyBase64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}'';
  };
  webhookSecret = pkgs.writeTextFile {
    name = "hub-native-operations-webhook-secret";
    destination = "/value";
    text = "native-hub-webhook-secret-v1";
  };
in
  testing.mkVMTest {
    name = "hub-native-operations";
    memory = 2048;
    headlessVcpuCount = 4;
    rootfsDeps =
      [
        pkgs.aos
        pkgs.aos.apm
        pkgs.aos.apr
        pkgs.aos.packageRuntime
        pkgs.aos-hub
        pkgs.coreutils
        pkgs.curl
        pkgs.grep
        pkgs.git
        pkgs.iproute2
        pkgs.jq
        pkgs.nix
        pkgs.openssh
        pkgs.sed
        jwtSecret
        probeSigners
        routeKeys
        webhookSecret
        publication.project
      ]
      ++ publication.nativeRoots;
    testScript =
      ''
        JWT_SECRET_DIR=${lib.escapeShellArg "${jwtSecret}"}
        PROBE_SIGNERS_DIR=${lib.escapeShellArg "${probeSigners}"}
        ROUTE_KEYS_DIR=${lib.escapeShellArg "${routeKeys}"}
        WEBHOOK_SECRET_DIR=${lib.escapeShellArg "${webhookSecret}"}
        PUBLICATION_PROJECT=${lib.escapeShellArg "${publication.project}"}
        AOS_PKG=${lib.escapeShellArg "${pkgs.aos}"}
        APM_PKG=${lib.escapeShellArg "${pkgs.aos.apm}"}
        APR_PKG=${lib.escapeShellArg "${pkgs.aos.apr}"}
        AOS_PACKAGE_RUNTIME_PKG=${lib.escapeShellArg "${pkgs.aos.packageRuntime}"}
        AOS_HUB_PKG=${lib.escapeShellArg "${pkgs.aos-hub}"}
        COREUTILS_PKG=${lib.escapeShellArg "${pkgs.coreutils}"}
        CURL_PKG=${lib.escapeShellArg "${pkgs.curl}"}
        GIT_PKG=${lib.escapeShellArg "${pkgs.git}"}
        GREP_PKG=${lib.escapeShellArg "${pkgs.grep}"}
        IPROUTE2_PKG=${lib.escapeShellArg "${pkgs.iproute2}"}
        JQ_PKG=${lib.escapeShellArg "${pkgs.jq}"}
        NIX_PKG=${lib.escapeShellArg "${pkgs.nix}"}
        OPENSSH_PKG=${lib.escapeShellArg "${pkgs.openssh}"}
        SED_PKG=${lib.escapeShellArg "${pkgs.sed}"}
      ''
      + builtins.readFile ./_hub-native-operations.sh;
  }
