# tests/fleet/apm-system-upgrade.nix - Refuse incomplete A/B system upgrades.
#
# Live, single-axis sysroot activation is retired. `apm image upgrade`
# now accepts only an authenticated raw OTA payload and stages it into the
# inactive A/B slot; host configuration changes use the evaluator/activation
# transaction instead. This test preserves the old pre-staged-toplevel fixture
# as an explicit fail-closed case: catalog metadata without an OTA payload must
# not create a configuration generation or change the running system.
#
# Single machine (N=1): the attempted upgrade is entirely local to the target.
# Its closure is pre-staged on disk, so no registry/cache peer is needed and the
# failure can be attributed specifically to incomplete image metadata.
#
# The target boots image generation 1 and completes its initial host-policy
# evaluation before the rejected upgrade is attempted.
# The registry advertises a different sysroot version and a valid toplevel
# closure, but deliberately omits `versions.platforms.*.images`. Dry-run may
# report the candidate; the real operation must reject it before mutation.
#
# ── Why the upgrade needs no network ───────────────────────────────────
# `extraClosures` pre-stages the entire server-2 closure onto the target's
# disk, so `apm image upgrade` finds every store path present and downloads
# nothing. Two details are handled here:
#   1. The full image ships `/usr/lib/aos/nix-registration`, and aos-nix-db.service loads it
#      at boot. That makes the pre-staged server-2 closure visible to
#      `nix-store --check-validity` without manual test seeding.
#   2. `apm image upgrade` reads SYSTEM-scope registries
#      (/etc/apm/registries.d for config, /var/lib/apm/remote for the synced
#      packages — types.rs), NOT the user scope that `apm registry add` /
#      `apm update` write. So we stage the registry directly in system scope
#      (same shape as tests/vm/apm/system.nix's mkSystemPreamble) rather than
#      going through `apm update` (which has no `--system` flag).
#
# File bodies (the package TOML) are shipped as base64 and decoded on the
# guest. `${pkgs...}` / `${...Top}` are Nix interpolations resolved at eval time.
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

  # server-test restores `nft` (and the other fleet CLI tools) on PATH; the
  # test inspects the live firewall ruleset with `nft list set`, which image
  # slimming dropped from the server profile.
  server1 = fleetSystem (mkSystem [
    ../../systems/server-test.nix
    (import ../../systems/_upgrade-http-fixture.nix {
      inherit lib pkgs;
      generation = 1;
    })
  ]);

  # gen-2's toplevel. Pre-staged on the target via `extraClosures`; the
  # registry entry's `store_path` names this exact path.
  server2Top = systems.server-2.config.system.build.toplevel;

  # Package TOML for the sysroot package "aos" at version "test-2", pointing at
  # the pre-staged server-2 toplevel. Mirrors apm-e2e.nix's packageTomlSkeleton,
  # parametrised over a real system toplevel and with `sysroot = true`
  # (upgrade_system only considers entries with that flag).
  #
  #   - name MUST equal systems.server's `aos.system.name` (default "aos") —
  #     upgrade_system looks up `reg.packages.get(&current_gen.package_name)`,
  #     and gen-1's package_name is "aos".
  #   - version "test-2" matches systems/server-2.nix's aos.system.version.
  #   - references are the real direct reference hashes from Nix's structured
  #     exportReferencesGraph metadata.
  #   - nar_hash is a placeholder: with nothing to download there is no verify
  #     step, so the value is never inspected.
  serverPkgToml = pkgs.mkDerivation {
    pname = "apm-system-upgrade-server2-registry-entry";
    version = "0";
    src = null;

    outputChecks.out = {};
    exportReferencesGraph.server2 = [server2Top];

    buildDeps = [
      pkgs.jq
      pkgs.coreutils
    ];

    dontStrip = true;
    dontNukeRefs = true;

    SERVER2_TOP = builtins.toString server2Top;

    phases = [
      {
        name = "build";
        script = ''
          set -eu
          mkdir -p "$out"

          references=$(
            jq -r --arg path "$SERVER2_TOP" '
              [
                .server2[]
                | select(.path == $path)
                | .references[]
                | split("/")[-1]
                | split("-")[0]
              ]
              | @json
            ' < "$NIX_ATTRS_JSON_FILE"
          )

          {
            printf '%s\n' '[package]'
            printf '%s\n' 'name = "aos"'
            printf '%s\n' 'description = "Upgrade test fixture (server-2 toplevel)"'
            printf '%s\n' 'license = "MIT"'
            printf '%s\n' 'maintainer = "test"'
            printf '%s\n' 'sysroot = true'
            printf '\n'
            printf '%s\n' '[[versions]]'
            printf '%s\n' 'version = "test-2"'
            printf '\n'
            printf '%s\n' '[versions.platforms.x86_64-linux]'
            printf 'store_path = "%s"\n' "$SERVER2_TOP"
            printf '%s\n' 'nar_hash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"'
            printf '%s\n' 'nar_size = 0'
            printf '%s\n' 'closure_size = 0'
            printf '%s\n' 'source_drv = ""'
            printf '%s\n' 'source_nar_hash = ""'
            printf 'references = %s\n' "$references"
          } > "$out/aos.toml"
        '';
      }
    ];
  };
in {
  name = "apm-system-upgrade";
  # One VM boot plus a complete pre-staged closure and fail-closed attempt.
  timeout = 600;

  machines = {
    # Python global `target`.
    target = {
      system = server1;
      # Pre-stage gen-2's full closure so `apm image upgrade` fetches
      # nothing over the network (see the header note).
      extraClosures = [server2Top];
    };
  };

  testScript =
    # python
    ''
      APM = ${builtins.toJSON "${pkgs.aos.apm}/bin/apm"}
      MOUNTPOINT = ${builtins.toJSON "${pkgs.util-linux}/bin/mountpoint"}
      NIX_STORE = ${builtins.toJSON "${pkgs.nix}/bin/nix-store"}
      SERVER2_TOP = ${builtins.toJSON "${server2Top}"}
      SERVER_PKG_TOML = ${builtins.toJSON "${serverPkgToml}/aos.toml"}
      STAT = ${builtins.toJSON "${pkgs.coreutils}/bin/stat"}
      TEST_HTTP_SERVER = ${builtins.toJSON "${pkgs.test-http-server}/bin/test-http-server"}
    ''
    + builtins.readFile ./_guest_fs_common.py
    + "\n"
    + builtins.readFile ./_apm-system-upgrade.py;
}
