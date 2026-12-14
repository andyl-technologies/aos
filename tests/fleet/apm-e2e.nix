# tests/fleet/apm-e2e.nix — End-to-end fleet test for apm + registry + cache.
#
# Two machines:
#   server (192.168.50.11): aos-registry-server package — git daemon on
#                            :9418, aos serve on :15000. Bootstrap socket
#                            on /run/aos-registry-server/bootstrap.sock.
#   client (192.168.50.10): relies on modules/base/apm.nix for `apm`
#                            and friends.
#
# The test drives the full apm flow over the fleet's multicast L2:
#   1. Server stands up; both units active; cache responds.
#   2. Server-side setup: real evaluated package testpkg-1.0.0 and its native
#      companions are pushed to `aos serve`, published into a signed registry
#      pointing `[caches]` at `http://server:15000/default`, released on
#      channel `stable`, and pushed to gitd.
#   3. Client: `apm registry add --trust-key` over `git://server:9418/test-reg`.
#   4. Client: `apm update` — git fetch verifies and extracts the release.
#   5. Client: `apm install testpkg` — NAR and native envelopes are fetched
#      from `aos serve` and materialized in the store and user profile.
{
  lib,
  mkSystem,
  pkgs,
  systems,
}: let
  serverWithRegistry = mkSystem [
    ../../systems/server-test.nix
    {
      aos.packages.aos-registry-server = {
        package = pkgs.aos-registry-server;
        bundle = true;
      };
    }
  ];

  mkFixturePackage = import ./_fixture-package.nix {inherit lib pkgs;};
  testPkg = mkFixturePackage {
    pname = "testpkg";
    version = "1.0.0";
    description = "Fleet test package";
    script = ''
      mkdir -p "$out/bin"
      printf '%s\n%s\n' '#!/bin/sh' 'echo "testpkg 1.0.0"' > "$out/bin/testpkg"
      chmod +x "$out/bin/testpkg"
    '';
  };
  testPkgPublication = import ./_container-publication-project.nix {
    inherit lib pkgs;
    packages = {
      testpkg = testPkg;
    };
  };
  testPkgClosureInfo = lib.build.closureInfo {inherit pkgs;} {
    rootPaths = [
      testPkg
      testPkgPublication.project
    ];
    pname = "apm-e2e-closure-info";
  };

  storePath = builtins.toString testPkg;
  deploymentPath = builtins.toString testPkg.deploymentArtifact;
  documentationPath = builtins.toString testPkg.documentationArtifact;
  testPkgStoreHash = builtins.substring 0 32 (baseNameOf storePath);
  serverStoreRoot = "/var/lib/aos-registry-server/store-root";
in {
  name = "apm-e2e";
  timeout = 900;
  bootTimeout = 600;
  systemReadyTimeout = 300;

  machines = {
    # Lexicographic order -> client=192.168.50.10, server=192.168.50.11.
    client = {
      system = systems.server-test;
    };

    server = {
      system = serverWithRegistry;
      hostStoreMount = true;
      extraClosures = [pkgs.aos.apr];
      packages = ["aos-registry-server"];
      metadata."host.nix" = ''
        {
          aos.networking.hostName = "server";
          aos.apm.desiredPackages = ["aos-registry-server"];
          "aos-registry-server".enable = true;
        }
      '';
    };
  };

  testScript =
    # python
    ''
      AOS = ${builtins.toJSON "${pkgs.aos}/bin/aos"}
      APM = ${builtins.toJSON "${pkgs.aos.apm}/bin/apm"}
      APR = ${builtins.toJSON "${pkgs.aos.apr}/bin/apr"}
      CHOWN = ${builtins.toJSON "${pkgs.coreutils}/bin/chown"}
      DEPLOYMENT_PATH = ${builtins.toJSON deploymentPath}
      DOCUMENTATION_PATH = ${builtins.toJSON documentationPath}
      GIT_BIN = ${builtins.toJSON "${pkgs.git}/bin"}
      MOUNT = ${builtins.toJSON "${pkgs.util-linux}/bin/mount"}
      MOUNTPOINT = ${builtins.toJSON "${pkgs.util-linux}/bin/mountpoint"}
      NIX_BIN = ${builtins.toJSON "${pkgs.nix}/bin"}
      NIX_STORE = ${builtins.toJSON "${pkgs.nix}/bin/nix-store"}
      SERVER_STORE_ROOT = ${builtins.toJSON serverStoreRoot}
      STORE_PATH = ${builtins.toJSON storePath}
      TEST_PKG_CLOSURE_INFO = ${builtins.toJSON "${testPkgClosureInfo}"}
      TEST_PKG_PUBLICATION_PROJECT = ${builtins.toJSON "${testPkgPublication.project}"}
      TEST_PKG_STORE_HASH = ${builtins.toJSON testPkgStoreHash}
    ''
    + builtins.readFile ./_apm-e2e.py;
}
