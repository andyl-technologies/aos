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
      import base64
      import json
      import pathlib
      import shlex

      def service_units(machine, pattern):
          command = (
              "systemctl list-unit-files --type=service --no-legend --no-pager "
              + shlex.quote(pattern)
              + " | awk '{print $1}'"
          )
          return [unit for unit in machine.succeed(command).splitlines() if unit]

      def service_unit_for(machine, executable):
          command = (
              "for unit in $(systemctl list-unit-files --type=service "
              "--no-legend --no-pager '*.service' | awk '{print $1}'); do "
              "if systemctl cat \"$unit\" | grep -Fq -- "
              + shlex.quote(executable)
              + "; then printf '%s\\n' \"$unit\"; fi; done"
          )
          units = [unit for unit in machine.succeed(command).splitlines() if unit]
          assert len(units) == 1, (executable, units)
          return units[0]

      # -- Initial two-axis state and running-system baseline -----------------
      target.wait_until_succeeds("test -S /run/dbus/system_bus_socket", timeout=120)
      target.wait_until_succeeds("curl -sf http://127.0.0.1:8000/", timeout=120)
      http_unit = service_unit_for(
          target, "${pkgs.test-http-server}/bin/test-http-server"
      )
      image_before = json.loads(
          target.succeed("cat /var/lib/profiles/image/state.json")
      )
      assert image_before["schema"] == "aos.image-generation-state/v1", image_before
      assert image_before["running"] == 1, image_before
      # This direct-kernel harness does not pass through sd-boot, so it cannot
      # produce boot-success evidence that clears the seeded pending marker.
      assert image_before.get("pending") == 1, image_before
      assert len(image_before["generations"]) == 1, image_before

      config_before = json.loads(
          target.succeed("cat /var/lib/profiles/system/state.json")
      )
      assert config_before["current_generation"] == 1, config_before
      assert config_before["next_generation"] == 2, config_before
      assert target.succeed("readlink /var/lib/profiles/system/current").strip() == "gen-1"

      # The initial typed policy omits the generation-2 endpoint and tunable.
      nftd_before = target.succeed(
          "nft list ruleset"
      )
      assert "8443" not in nftd_before, "gen-1 should not yet open port 8443"

      # gen-2-only surfaces are absent on gen-1.
      target.fail("test -e /etc/aos/upgrade-test/marker.conf")
      assert service_units(target, "aos-upgrade-test-marker.service") == []
      removed_units = service_units(target, "aos-upgrade-removed.service")
      assert len(removed_units) == 1, removed_units
      target.succeed(f"systemctl is-active {shlex.quote(removed_units[0])}")
      target.fail("test -e /run/removed-stop-ran")

      # gen-1 has no tcp_keepalive_time drop-in → the kernel default (7200).
      baseline_keepalive = target.succeed(
          "cat /proc/sys/net/ipv4/tcp_keepalive_time"
      ).strip()
      assert baseline_keepalive == "7200", (
          f"unexpected baseline keepalive {baseline_keepalive!r}"
      )

      http_pid_before = int(target.succeed(
          f"systemctl show -p MainPID --value {shlex.quote(http_unit)}"
      ).strip())
      dbus_pid_before = int(target.succeed(
          "systemctl show -p MainPID --value dbus.service"
      ).strip())
      assert dbus_pid_before > 0, "dbus.service has no MainPID before upgrade"

      # -- Stage deliberately incomplete system registry metadata -------------
      # /etc/apm/registries.d/<name>.toml for the config + the package TOML in
      # the system cache dir /var/lib/apm/remote/<name>/packages/<letter>/.
      # (apm reads system-scope registries from these paths; package "aos" →
      # letter dir "a".) /var/lib is persistent; /etc/apm is the live overlay,
      # written before the upgrade reads it.
      package_toml_b64 = base64.b64encode(
          pathlib.Path("${serverPkgToml}/aos.toml").read_bytes()
      ).decode()

      # The registry config (registries.d/*.toml) is simple, shell-safe text —
      # write it with a quoted heredoc. Its url is never fetched (the package is
      # pre-staged in the cache dir) but it must be `enabled` so
      # `config.enabled_registries()` surfaces it.
      target.succeed(
          "set -eu\n"
          "mkdir -p /etc/apm/registries.d /var/lib/apm/remote/test-reg/packages/a\n"
          "cat > /etc/apm/registries.d/test-reg.toml <<'EOF'\n"
          "[registry]\n"
          'name = "test-reg"\n'
          'url = "file:///var/lib/apm/remote/test-reg"\n'
          "priority = 500\n"
          "enabled = true\n"
          "\n"
          "[registry.signing]\n"
          "required = false\n"
          "EOF\n"
          f"echo {package_toml_b64} | base64 -d > /var/lib/apm/remote/test-reg/packages/a/aos.toml\n"
      )

      # The closure is valid and present, isolating the refusal to missing OTA
      # metadata rather than a download or Nix database failure.
      target.succeed(
          "systemctl is-active aos-host-store-seed.service\n"
          "${pkgs.util-linux}/bin/mountpoint -q /nix/var/nix/gcroots/aos-profiles\n"
          "test \"$(${pkgs.coreutils}/bin/stat -c %d:%i /var/lib/profiles)\" = "
          "\"$(${pkgs.coreutils}/bin/stat -c %d:%i /nix/var/nix/gcroots/aos-profiles)\"\n"
          "${pkgs.nix}/bin/nix-store --check-validity '${server2Top}'\n",
          timeout=120,
      )

      # -- Dry-run resolves the different image version -----------------------
      # upgrade_system prints "Current sysroot: aos 0.1.0 ..." and "Upgrade
      # available: aos 0.1.0 -> test-2"; both version strings are the
      # unambiguous signal the test-2 entry was recognised.
      out = target.succeed(
          "HOME=/tmp ${pkgs.aos.apm}/bin/apm image upgrade --dry-run 2>&1",
          timeout=120,
      )
      assert "test-2" in out, f"dry-run did not surface the test-2 target: {out!r}"
      assert "0.1.0" in out, f"dry-run did not name the current 0.1.0 gen: {out!r}"

      # -- Real operation refuses the incomplete image before mutation --------
      target.succeed(
          "if HOME=/tmp ${pkgs.aos.apm}/bin/apm image upgrade --yes "
          "> /tmp/apm-system-upgrade.out 2>&1; then exit 1; fi",
          timeout=300,
      )
      out = target.succeed("cat /tmp/apm-system-upgrade.out")
      print("=== rejected apm image upgrade output ===\n" + out)
      assert "no authenticated raw delivery" in out, out

      image_after = json.loads(
          target.succeed("cat /var/lib/profiles/image/state.json")
      )
      config_after = json.loads(
          target.succeed("cat /var/lib/profiles/system/state.json")
      )
      assert image_after == image_before, (image_before, image_after)
      assert config_after == config_before, (config_before, config_after)
      target.succeed("test -e /var/lib/profiles/system/current")

      # No live configuration surface or daemon changed as a side effect.
      target.fail("test -e /etc/aos/upgrade-test/marker.conf")
      assert service_units(target, "aos-upgrade-test-marker.service") == []
      target.succeed(f"systemctl is-active {shlex.quote(removed_units[0])}")
      target.fail("test -e /run/removed-stop-ran")
      assert target.succeed("nft list ruleset") == nftd_before
      assert target.succeed(
          "cat /proc/sys/net/ipv4/tcp_keepalive_time"
      ).strip() == baseline_keepalive
      assert int(target.succeed(
          f"systemctl show -p MainPID --value {shlex.quote(http_unit)}"
      ).strip()) == http_pid_before
      assert int(target.succeed(
          "systemctl show -p MainPID --value dbus.service"
      ).strip()) == dbus_pid_before
      failed = [
          line
          for line in target.succeed("systemctl --failed --no-legend").splitlines()
          if line.strip() and "aos-registry-sync.service" not in line
      ]
      assert not failed, f"failed units after rejected upgrade: {failed!r}"
    '';
}
