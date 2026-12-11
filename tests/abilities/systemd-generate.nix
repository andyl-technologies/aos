# tests/abilities/systemd-generate.nix — Stage-3 full-pipeline check.
#
# Drives `pkgs/system/_systemd-abilities/platform/system.nix` end-to-end: declare a handful of
# representative services / timers via the typed `systemd.*` options,
# evalModules with the real system.nix module, force-build the resulting
# `system.build.systemdSystemUnits` derivation, and inspect its output
# directory to assert that every expected file and symlink was produced.
#
# Complements `tests/abilities/systemd-lib.nix`, which tests the individual
# `*-ToUnit` renderers and the `script → ExecStart` compilation in
# isolation. This file exercises the glue between those renderers,
# `generateUnits`, and the actual `$out/etc/systemd/system/` layout so
# that stage 4's consumer swap in `modules/base/build.nix` can proceed
# confident that `${config.system.build.systemdSystemUnits}` produces a
# well-formed directory.
#
# Runs via `nix-build -A checks.systemd-generate`.
{
  pkgs,
  lib,
}: let
  systemdModule = import ./_systemd-platform-module.nix;
  unselectedSystemdModule = args:
    import ../../pkgs/system/_systemd-abilities/platform/system.nix (
      args
      // {
        abilitySelection = null;
        packageArtifactFor = selector: let
          packageName =
            if selector.package == "self"
            then "systemd"
            else selector.package;
          package = pkgs.${packageName};
        in
          package.${selector.output} or package;
      }
    );
  systemdLib = import ../../pkgs/system/_systemd-abilities/platform/render.nix {inherit lib pkgs;};

  # Minimal module set: just system.nix plus a synthetic config module
  # that declares a handful of services covering the patterns we care
  # about at stage 3. Deliberately does NOT pull in the whole AOS
  # module tree — we want this check to fail in a way that points at
  # system.nix / lib.nix / unit-options.nix, not at an unrelated
  # module deep in modules/services/.
  syntheticConfig = {
    config.systemd = {
      # A plain service with a compiled script.
      services.hello-world = {
        description = "Hello world stage-3 service";
        wantedBy = ["multi-user.target"];
        after = ["network.target"];
        serviceConfig.Type = "oneshot";
        script = "echo hello from stage 3";
      };

      # A service with direct ExecStart and a required dependency.
      services.with-requires = {
        description = "Service with direct ExecStart and Requires=";
        wantedBy = ["multi-user.target"];
        requires = ["network-online.target"];
        serviceConfig = {
          Type = "simple";
          ExecStart = "/bin/true";
        };
      };

      # A timer that schedules a service.
      timers.periodic = {
        description = "Periodic timer";
        wantedBy = ["timers.target"];
        timerConfig = {
          OnBootSec = "5min";
          OnUnitActiveSec = "10min";
          Unit = "hello-world.service";
        };
      };

      # A target with dependencies.
      targets.my-target = {
        description = "Custom target";
        wants = ["hello-world.service"];
      };

      # Typed declarations cover drop-ins, masks, aliases, and install links.
      services.upstream = {
        overrideStrategy = "asDropin";
        serviceConfig = {
          ExecStart = "/bin/true";
          Environment = "AOS_OVERRIDE=1";
        };
      };
      services.masked = {
        enable = false;
        serviceConfig.ExecStart = "/bin/true";
      };
      services.fresh.serviceConfig.ExecStart = "/bin/true";
      services.primary = {
        aliases = ["alias.service"];
        serviceConfig.ExecStart = "/bin/true";
      };
      services.replacement = {
        wantedBy = ["multi-user.target"];
        serviceConfig.ExecStart = "/bin/true";
      };
    };
  };

  result = lib.evalModules {
    modules = [systemdModule syntheticConfig];
    inherit pkgs lib;
  };
  unselectedResult = lib.evalModules {
    modules = [unselectedSystemdModule];
    inherit pkgs lib;
  };

  typedCrossCategoryRejected =
    !(builtins.tryEval (
      builtins.toJSON ((lib.evalModules {
          modules = [systemdModule];
          packageModules = [
            {
              name = "service-owner";
              module.config.systemd.services.collision = {
                name = "collision.service";
                serviceConfig.ExecStart = "/bin/true";
              };
            }
            {
              name = "target-owner";
              module.config.systemd.targets.collision.name = "collision.service";
            }
          ];
          inherit pkgs lib;
        })
        .config
        .system
        .build
        .systemdUnitOwners)
    ))
    .success;

  pureUnits = result.config.system.build.systemdUnitBodies;
  # Standalone systemd evaluation exposes the same manifest-shaped slice that
  # the full base build binds to `system.build.configManifest`.
  manifest = result.config.system.build.systemdMaterializationData;
  systemUnits = systemdLib.materializeUnits {
    type = "system";
    inherit (manifest) etc jobScripts;
  };
  manifestSystemdEntries = lib.filterAttrs (path: _entry: lib.hasPrefix "systemd/system/" path) manifest.etc;
  expectedMaterializedPaths = builtins.map (path: lib.removePrefix "systemd/system/" path) (builtins.attrNames manifestSystemdEntries);
  expectedMaterializedPathsText = lib.concatStringsSep "\n" expectedMaterializedPaths + "\n";

  # Pull out the rendered unit texts at eval time so we can include
  # spot-checks at build time without having to grep the output dir
  # for every single assertion.
  helloService = result.config.systemd.units."hello-world.service".text;
  withRequiresService = result.config.systemd.units."with-requires.service".text;
  periodicTimer = result.config.systemd.units."periodic.timer".text;
  myTarget = result.config.systemd.units."my-target.target".text;

  containsStr = needle: haystack:
    builtins.match ".*${lib.escapeRegex needle}.*" haystack != null;

  evalChecks = [
    {
      cond =
        unselectedResult.config.system.build.systemdUnitBodies
        == {}
        && unselectedResult.config.systemd.units == {};
      msg = "systemd-generate: unselected systemd manager emitted platform configuration";
    }
    {
      cond = !lib.isDerivation pureUnits;
      msg = "systemd-generate: generateUnits output must be a pure attrset";
    }
    {
      cond = typedCrossCategoryRejected;
      msg = "systemd-generate: typed unit categories must reject final-name collisions";
    }
    {
      cond = builtins.all (unit: builtins.isString unit.text && builtins.isString unit.mode) (builtins.attrValues pureUnits);
      msg = "systemd-generate: every pure unit must carry string text/mode fields";
    }
    {
      cond = manifest.etc."systemd/system/upstream.service.d/overrides.conf".kind == "text";
      msg = "systemd-generate: asDropin unit did not flatten to overrides.conf in the manifest";
    }
    {
      cond =
        manifest.etc."systemd/system/masked.service"
        == {
          kind = "symlink";
          target = "/dev/null";
        };
      msg = "systemd-generate: disabled unit did not flatten to a /dev/null manifest symlink";
    }
    {
      cond =
        manifest.etc."systemd/system/alias.service"
        == {
          kind = "symlink";
          target = "primary.service";
        };
      msg = "systemd-generate: generated alias did not replace package leaf";
    }
    {
      cond =
        manifest.etc."systemd/system/multi-user.target.wants/replacement.service"
        == {
          kind = "symlink";
          target = "../replacement.service";
        };
      msg = "systemd-generate: generated wantedBy did not replace package leaf";
    }
    {
      cond = containsStr "Description=Hello world stage-3 service" helloService;
      msg = "systemd-generate: hello-world.service missing Description=";
    }
    {
      cond = containsStr "After=network.target" helloService;
      msg = "systemd-generate: hello-world.service missing After=network.target";
    }
    {
      cond = containsStr "ExecStart=#aos-jobscript:" helloService;
      msg = "systemd-generate: hello-world.service ExecStart should be a job-script placeholder at eval time";
    }
    {
      cond = containsStr "Type=oneshot" helloService;
      msg = "systemd-generate: hello-world.service missing Type=oneshot";
    }
    {
      cond = containsStr "ExecStart=/bin/true" withRequiresService;
      msg = "systemd-generate: with-requires.service has wrong ExecStart";
    }
    {
      cond = containsStr "Requires=network-online.target" withRequiresService;
      msg = "systemd-generate: with-requires.service missing Requires=network-online.target";
    }
    {
      cond = containsStr "OnBootSec=5min" periodicTimer;
      msg = "systemd-generate: periodic.timer missing OnBootSec";
    }
    {
      cond = containsStr "Unit=hello-world.service" periodicTimer;
      msg = "systemd-generate: periodic.timer missing Unit=hello-world.service";
    }
    {
      cond = containsStr "Wants=hello-world.service" myTarget;
      msg = "systemd-generate: my-target.target missing Wants=hello-world.service";
    }
  ];
  evalAssertions =
    builtins.foldl' (
      ok: check:
        lib.throwIfNot check.cond check.msg ok
    )
    true
    evalChecks;
in
  pkgs.mkDerivation {
    pname = "systemd-generate-check";
    version = "0";
    src = null;

    # Pull the synthetic system-units derivation into the closure so it
    # gets built (and thus inspected at build time) as part of this
    # check's dependency graph.
    buildDeps = [systemUnits];

    expectedPaths = expectedMaterializedPathsText;
    passAsFile = ["expectedPaths"];

    phases = [
      {
        name = "check";
        script =
          ''
            EVAL_ASSERTIONS=${lib.escapeShellArg (builtins.toString evalAssertions)}
            UNITS_DIR="${systemUnits}"
          ''
          + builtins.readFile ./_systemd-generate.bash;
      }
    ];

    meta.description = "Stage-3 end-to-end check for pkgs/system/_systemd-abilities/platform/system.nix";
  }
