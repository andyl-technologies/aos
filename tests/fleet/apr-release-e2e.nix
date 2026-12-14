# tests/fleet/apr-release-e2e.nix — End-to-end `apr release` over the fleet.
#
# Exercises the all-or-nothing `apr release` producer pipeline and a real
# consumer install across the fleet's multicast L2:
#
#   registry (192.168.50.11): aos-registry-server (gitd :9418) +
#     test-static-cache-server (:8000, serving /var/lib/test-static-cache-server).
#     The producer publishes an evaluated Nix package with its native
#     deployment envelope, `apr create`s a signed registry, and runs `apr release`
#     to stage + upload the static binary cache to the served directory,
#     advertise `[caches]`, initialize the signed `stable` channel, and sign the
#     release tag — then pushes the registry git to gitd so the consumer can
#     verify and sync it.
#   client (192.168.50.10): package-less. `apm registry add --trust-key` over
#     git://, then `apm install` pulls the NAR and native companion envelopes
#     from the HTTP-served static cache.
#
# A second release of the same closure asserts the remote-skip path: nothing is
# regenerated.
{
  lib,
  mkSystem,
  pkgs,
  systems,
}: let
  serverWithRegistry = mkSystem [
    ../../systems/server-test.nix
    {
      aos.packages =
        lib.genAttrs
        ["aos-registry-server" "test-static-cache-server"]
        (name: {
          package = pkgs.${name};
          bundle = true;
        });
    }
  ];

  # Real evaluated package with a native deployment envelope and zero store
  # runtime dependencies so client installation exercises the full native
  # admission path over HTTP static cache transfer.
  mkFixturePackage = import ./_fixture-package.nix {inherit lib pkgs;};
  relpkg = mkFixturePackage {
    pname = "relpkg";
    # Distinct from the registry release tags below so the test proves the
    # positional `<SEMVER>` sets only the registry release tag.
    version = "1.2.3";
    description = "apr release fleet fixture";
    script = ''
      mkdir -p "$out/bin"
      printf '%s\n%s\n' '#!/bin/sh' 'echo "relpkg 1.2.3"' > "$out/bin/relpkg"
      chmod +x "$out/bin/relpkg"
    '';
  };
  relpkgPublication = import ./_container-publication-project.nix {
    inherit lib pkgs;
    packages = {
      relpkg = relpkg;
    };
  };
  relpkgClosureInfo = lib.build.closureInfo {inherit pkgs;} {
    rootPaths = [
      relpkg
      pkgs.sqlite
      relpkgPublication.project
    ];
    pname = "apr-release-e2e-closure-info";
  };

  releaseTag = "1.0.0";
  secondReleaseTag = "2.0.0";
  storePath = builtins.toString relpkg;
in {
  name = "apr-release-e2e";
  timeout = 1200;
  bootTimeout = 600;
  systemReadyTimeout = 300;

  machines = {
    # Lexicographic order -> client=192.168.50.10, registry=192.168.50.11.
    client = {
      system = systems.server-test;
    };

    registry = {
      system = serverWithRegistry;
      hostStoreMount = true;
      extraClosures = [pkgs.aos.apr];
      packages = ["aos-registry-server" "test-static-cache-server"];
      metadata."host.nix" = ''
        {
          aos.networking.hostName = "registry";
          aos.apm.desiredPackages = ["aos-registry-server" "test-static-cache-server"];
          "aos-registry-server".enable = true;
          "test-static-cache-server".enable = true;
        }
      '';
      varSizeMiB = 4096;
    };
  };

  testScript =
    # python
    ''
      APM = ${builtins.toJSON "${pkgs.aos.apm}/bin/apm"}
      APR = ${builtins.toJSON "${pkgs.aos.apr}/bin/apr"}
      CHOWN = ${builtins.toJSON "${pkgs.coreutils}/bin/chown"}
      GIT_BIN = ${builtins.toJSON "${pkgs.git}/bin"}
      MOUNT = ${builtins.toJSON "${pkgs.util-linux}/bin/mount"}
      MOUNTPOINT = ${builtins.toJSON "${pkgs.util-linux}/bin/mountpoint"}
      NIX_BIN = ${builtins.toJSON "${pkgs.nix}/bin"}
      NIX_STORE = ${builtins.toJSON "${pkgs.nix}/bin/nix-store"}
      RELEASE_TAG = ${builtins.toJSON releaseTag}
      RELPKG_CLOSURE_INFO = ${builtins.toJSON "${relpkgClosureInfo}"}
      RELPKG_PUBLICATION_PROJECT = ${builtins.toJSON "${relpkgPublication.project}"}
      RELPKG_VERSION = ${builtins.toJSON relpkg.version}
      SECOND_RELEASE_TAG = ${builtins.toJSON secondReleaseTag}
      SQLITE3 = ${builtins.toJSON "${pkgs.sqlite}/bin/sqlite3"}
      STORE_PATH = ${builtins.toJSON storePath}
    ''
    + builtins.readFile ./_apr-release-e2e.py;
}
