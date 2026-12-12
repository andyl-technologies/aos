# tests/fleet/apm-registry-upgrade.nix - Refuse a downloaded incomplete image.
#
# The networked counterpart of apm-system-upgrade.nix publishes a signed
# sysroot package and full static cache, then resolves, downloads, verifies,
# and imports the generation delta through the normal registry porcelain.
# The catalog deliberately omits an authenticated raw OTA image. Image-based
# systems must reject this incomplete candidate without creating a config
# generation, changing boot selection, or activating any live system policy.
# Full A/B upgrade and rollback behavior is covered by system-image-rollback.
#
# The target begins without the candidate closure. Store validity checks,
# download output, and HTTP NAR requests prove the network transfer completed
# before the exact missing-image rejection is accepted.
#
# Machines (lexicographic order: registry=192.168.50.10, target=192.168.50.11):
#   registry: aos-registry-server package (gitd :9418, cache :15000)
#             + static-cache package (:8000)
#             + extraClosures = [server2Top] (the producer owns the
#             closure) + a /var big enough for the compressed full-closure
#             static cache (~540 MiB).
#   target:   direct upgrade HTTP fixture (same reconcile surface as
#             apm-system-upgrade.nix so its refusal assertions carry over). No
#             extraClosures; the delta must come off the wire, but a
#             /var big enough for the NAR cache + imported store paths
#             (the /nix overlay upper lives on the var partition).
{
  lib,
  mkSystem,
  pkgs,
  systems,
}: let
  fleetSystem = evaluated: {
    # Re-expose extendModules so the harness can bake per-VM identity.
    inherit (evaluated) config options extendModules;
    build = {
      toplevel = evaluated.config.system.build.toplevel;
      kernel = evaluated.config.system.build.kernel;
      initrd = evaluated.config.system.build.initrd;
      image = evaluated.config.system.build.image;
    };
    checks = evaluated.config.system.build.checks;
  };

  # Both machines boot with a baked /var, so the
  # guest agent rides the /var seed; identity + the seeded package list are
  # baked into /etc. They hand-seed the registry (git) and probe HTTP/firewall
  # (curl/nft).
  # server-test provides the bundled agent + those CLI tools (the production
  # server keeps both out of the slim image). The registry additionally
  # re-bundles its fixtures.
  registrySystem = fleetSystem (mkSystem [
    ../../systems/server-test.nix
    {
      aos.packages =
        lib.genAttrs
        ["aos-registry-server" "test-static-cache-server"]
        (name: {
          package = pkgs.${name};
          bundle = true;
        });
      # The static server binds this directory before publication fills it.
      environment.etc."tmpfiles.d/fleet-registry-cache.conf".text = ''
        d /var/lib/sysreg-cache 0755 root root - -
      '';
    }
  ]);

  targetSystem = fleetSystem (mkSystem [
    ../../systems/server-test.nix
    (import ../../systems/_upgrade-http-fixture.nix {
      inherit lib pkgs;
      generation = 1;
    })
  ]);

  server2Top = systems.server-2.config.system.build.toplevel;
in {
  name = "apm-registry-upgrade";
  # Two VM boots + fixture/package activation + full-closure static cache generation
  # (zstd over ~1.6 GB) + ~270 MiB cross-VM NAR transfer, verified import,
  # and unchanged-state assertions. Allow sandbox CPU/IO contention.
  timeout = 1800;
  # Guest initialization and metadata reconciliation precede the scenario.
  bootTimeout = 600;
  systemReadyTimeout = 300;

  machines = {
    registry = {
      system = registrySystem;
      packages = ["aos-registry-server" "test-static-cache-server"];
      metadata."host.nix" = ''
        {
          aos.networking.hostName = "registry";
          aos.apm.desiredPackages = ["aos-registry-server" "test-static-cache-server"];
          "aos-registry-server".enable = true;
          "test-static-cache-server".enable = true;
        }
      '';
      extraClosures = [server2Top pkgs.aos.apr];
      # `apr cache generate` rewrites the FULL ~1.5 GiB system closure into
      # the registry store under /var/lib AND writes the compressed static
      # cache (~540 MiB) alongside it, so /var needs well over 1.5 GiB free.
      # 1536 MiB (the old baked size) overflowed mid-generation; 3072 MiB
      # matches install-from-image.nix's headroom for the same workload.
      # Identity is baked into /etc and /var into the per-machine
      # disk at this size (baking identity already forks the image per machine,
      # so a shared var-less base buys nothing here).
      varSizeMiB = 3072;
      varProvisioning = "baked";
    };

    target = {
      system = targetSystem;
      # The download lands twice on /var: the NAR cache under
      # /var/lib/apm/cache (~270 MiB compressed for the gen-2 delta)
      # AND the imported store paths (the /nix overlay upper lives on
      # the var partition). Sized to match the registry for headroom.
      varSizeMiB = 3072;
      varProvisioning = "baked";
    };
  };

  testScript =
    # python
    ''
      APM = ${builtins.toJSON "${pkgs.aos.apm}/bin/apm"}
      APR = ${builtins.toJSON "${pkgs.aos.apr}/bin/apr"}
      AWK = ${builtins.toJSON "${pkgs.gawk}/bin/awk"}
      CHOWN = ${builtins.toJSON "${pkgs.coreutils}/bin/chown"}
      NIX_STORE = ${builtins.toJSON "${pkgs.nix}/bin/nix-store"}
      NSENTER = ${builtins.toJSON "${pkgs.util-linux}/bin/nsenter"}
      SERVER2_TOP = ${builtins.toJSON "${server2Top}"}
      TEST_HTTP_SERVER = ${builtins.toJSON "${pkgs.test-http-server}/bin/test-http-server"}
    ''
    + builtins.readFile ./_guest_fs_common.py
    + "\n"
    + builtins.readFile ./_apm-registry-upgrade.py;
}
