##! Replays optional native profile policies from their retained operator sources.
{
  lib,
  system,
  systems ? {},
}: let
  debug = system.extendModules {
    modules = [
      {
        aos.profiles.debug = {
          enable = true;
          autologin = true;
        };
      }
    ];
  };
  localeOverride = system.extendModules {
    runtimeModules = [./_native-locale-override.nix];
  };
  localeEffects = localeOverride.config.aos.abilities.configuration.operations.file.effects;
  localeSession = localeOverride.config.environment.sessionVariables;
  replay = selected:
    import ./native-stage-replay.nix {
      inherit lib;
      inherit (selected) config;
    };
  evaluateBundle = bundle: let
    descriptor = bundle.nativeEvaluationDescriptor;
    original = descriptor.nativeEvaluationInputs;
  in
    lib.evalPackageModules {
      inherit (original) packages scope;
      operatorModules = original.configuration;
      runtimeModules = original.runtimeConfiguration;
      evaluationInput = descriptor;
    };
  serviceNodes = graph:
    lib.filterAttrs (_: node: builtins.elem "serviceManagement" node.identity) graph.nodes;
  findService = nodes: instance: let
    matches = builtins.filter (node: (node.input.instance or null) == instance) (builtins.attrValues nodes);
  in
    assert builtins.length matches == 1; builtins.head matches;
  canonicalReleaseCheck = selected: let
    hostBundle = selected.config.system.build.hostDeploymentBundle;
    initrdBundle = selected.config.system.build.initrdDeploymentBundle;
    replayedHost = evaluateBundle hostBundle;
    replayedInitrd = evaluateBundle initrdBundle;
    imageServices = serviceNodes hostBundle.nativeTransaction.graph;
    replayedServices = serviceNodes replayedHost.deployment.graph;
    hostSeed = findService replayedServices "boot-preparations.aos-host-store-seed";
    bootCommit = findService replayedServices "configuration-evaluation.image-boot-commit";
    commitArgs = (builtins.head bootCommit.input.lifecycle.start).executable.arguments;
  in
    assert replayedHost.config.aos.boot.secureBoot.enable;
    assert replayedHost.config.aos.boot.secureBoot.measuredBoot.enable;
    assert replayedHost.config.aos.boot.recovery.enable;
    assert replayedInitrd.config.aos.boot.secureBoot.enable;
    assert replayedInitrd.config.aos.boot.secureBoot.measuredBoot.enable;
    assert replayedInitrd.config.aos.boot.recovery.enable;
    assert replayedInitrd.deployment.graph == initrdBundle.nativeTransaction.graph;
    assert replayedInitrd.deployment.scope == initrdBundle.nativeTransaction.scope;
    assert replayedServices == imageServices;
    assert hostSeed.input.environment.variables.AOS_RECOVERY_ENABLED == "true";
    assert builtins.elem "--require-attestation-quote" commitArgs;
    assert builtins.elem "--boot-measurements-executable" commitArgs;
    assert builtins.elem "--pcr-public-key" commitArgs; true;
in
  {
    debug = replay debug;
    localeOverride = replay localeOverride;
    debugPolicy = assert debug.config.aos.getty.autologin.enable;
    assert debug.config.aos.security.level == "debug"; true;
    localeOverridePolicy = assert localeOverride.config.aos.system.locale == "de_DE.UTF-8";
    assert localeSession.LANG == "en_US.UTF-8";
    assert localeEffects.host-locale-profile.input.content == "export LANG=${lib.escapeShellArg localeSession.LANG}\nexport LOCPATH=${lib.escapeShellArg localeSession.LOCPATH}\n";
    assert localeEffects.host-locale-conf.input.content == "LANG=${lib.escapeShellArg localeSession.LANG}\n";
    assert localeOverride.config.aos.configurationLower.files."profile.d/20-locale.sh".text == localeEffects.host-locale-profile.input.content;
    assert localeOverride.config.aos.configurationLower.files."locale.conf".text == localeEffects.host-locale-conf.input.content; true;
  }
  // lib.optionalAttrs (systems ? aos-experimental) {
    canonicalRelease = canonicalReleaseCheck systems.aos-experimental;
  }
  // lib.optionalAttrs (systems ? server-secureboot) {
    serverSecureBoot = replay systems.server-secureboot;
  }
  // lib.optionalAttrs (systems ? server-measured-boot) {
    serverMeasuredBoot = replay systems.server-measured-boot;
  }
