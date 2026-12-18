##! Composable AOS sandbox base root tree builder (`pkgs.mkSandboxBase`).
##!
##! Builds a plain read-only merged-usr root directory at `$out` (satisfying
##! `Spec.validStorePath`) with guest systemd PID 1, native AOS abilities/APM
##! runtime, `aos-sandbox-guest`, and arbitrary user `packages` and Nix
##! configuration `modules` pre-evaluated into the base's native deployment
##! bundle.
{
  lib,
  pkgs,
  ociTools,
}: {
  name ? "aos-sandbox-base",
  version ? "0.4.0",
  packages ? [],
  modules ? [],
  extraPackageModules ? [],
  osRelease ? {
    name = "aos";
    version = "0.1.0";
  },
  prettyName ? "${osRelease.name} ${osRelease.version} (AOS Sandbox)",
  description ? "Read-only merged-usr root tree with guest systemd PID 1 and native AOS abilities for local sandboxes",
  evidenceSources ? [],
}: let
  uniqueByPath = lib.uniqueBy (value: builtins.unsafeDiscardStringContext (builtins.toString value));

  basePackageRoots = [
    pkgs.glibc
    pkgs.gcc-libs
    pkgs.ca-certificates
    pkgs.bash
    pkgs.coreutils
    pkgs.findutils
    pkgs.grep
    pkgs.sed
    pkgs.util-linux
    pkgs.nix
    pkgs.systemd
    pkgs.dbus
    pkgs.apm
    pkgs.aos-package-runtime
    pkgs.aos-sandbox-guest
  ];

  packageRoots = uniqueByPath (basePackageRoots ++ packages);

  packageModules = uniqueByPath (
    packageRoots
    ++ [
      pkgs.aos-filesystem-provider
      pkgs.aos-configuration-provider
      pkgs.aos-init-provider
      pkgs.aos-host-policy
      pkgs.aos-sandbox-guest
    ]
    ++ extraPackageModules
  );

  startupExecutable = builtins.unsafeDiscardStringContext "${pkgs.aos-package-runtime}/bin/aos-package-runtime";
  systemdExecutable = builtins.unsafeDiscardStringContext "${pkgs.systemd}/lib/systemd/systemd";

  # Retain an immutable replay module via `builtins.toFile` (avoiding IFD under
  # `--option allow-import-from-derivation false`) and evaluate the matching
  # in-memory module directly so read-only `nix-instantiate --eval` never needs
  # the file materialized in `/nix/store` beforehand.
  sandboxInitConfiguration = builtins.toFile "${name}-native-init-configuration" ''
    {lib, ...}: {
      aos.initSystem.container = true;
      aos.initSystem.containerStartupExecutable = "${startupExecutable}";
      aos.journald.storage = lib.mkDefault "volatile";
      aos.journald.maxUseBytes = lib.mkDefault 16777216;
      aos.abilities.initSystem.operations.install.effects.default.input = {
        executable = lib.mkDefault "${systemdExecutable}";
        arguments = lib.mkDefault [];
      };
    }
  '';

  sandboxInitModule = {lib, ...}: {
    _file = sandboxInitConfiguration;
    aos.initSystem.container = true;
    aos.initSystem.containerStartupExecutable = startupExecutable;
    aos.journald.storage = lib.mkDefault "volatile";
    aos.journald.maxUseBytes = lib.mkDefault 16777216;
    aos.abilities.initSystem.operations.install.effects.default.input = {
      executable = lib.mkDefault systemdExecutable;
      arguments = lib.mkDefault [];
    };
  };

  normalizeModule = index: mod:
    if builtins.isPath mod || builtins.isString mod
    then builtins.toString mod
    else if builtins.isAttrs mod && mod ? outPath
    then builtins.toString mod
    else
      builtins.toFile "${name}-module-${toString index}.nix" (
        if builtins.isFunction mod
        then throw "mkSandboxBase: `modules` entries must be store paths, file paths, or `.nix` text strings (got a Nix function at index ${toString index})"
        else builtins.toString mod
      );

  normalizedModules = lib.imap normalizeModule modules;
  configuration = [sandboxInitConfiguration] ++ normalizedModules;
  evaluatedConfiguration = [sandboxInitModule] ++ normalizedModules;
in
  ociTools.mkContainerRoot {
    inherit
      pkgs
      version
      packageRoots
      packageModules
      configuration
      evaluatedConfiguration
      osRelease
      prettyName
      description
      ;
    pname = name;
    loadNixDb = false;
    setupOnly = true;
    evidenceSources =
      [
        ./mk-sandbox-base.nix
        sandboxInitConfiguration
      ]
      ++ evidenceSources;
    explicitFacade = [
      {
        name = "bash";
        target = "${pkgs.bash}/bin/bash";
      }
      {
        name = "sh";
        target = "${pkgs.bash}/bin/bash";
      }
      {
        name = "apm";
        target = "${pkgs.apm}/bin/apm";
      }
    ];
    extraDirectories = [
      {
        path = "/home/sandbox";
        mode = "0755";
      }
    ];
    extraSymlinks = [
      {
        path = "/usr/lib/systemd/systemd";
        target = "${pkgs.systemd}/lib/systemd/systemd";
      }
      {
        path = "/usr/bin/init";
        target = "/lib/systemd/systemd";
      }
      {
        path = "/etc/systemd/system/default.target";
        target = "multi-user.target";
      }
      {
        path = "/etc/systemd/system/sigpwr.target";
        target = "poweroff.target";
      }
      {
        path = "/etc/systemd/system/halt.target";
        target = "poweroff.target";
      }
      {
        path = "/etc/systemd/system/reboot.target";
        target = "poweroff.target";
      }
      {
        path = "/usr/lib/aos-container/apply-host-config";
        target = "${pkgs.aos-sandbox-guest}/libexec/aos-sandbox-guest/apply-host-config";
      }
      {
        path = "/usr/lib/aos-container/host-config-ctl";
        target = "${pkgs.aos-sandbox-guest}/libexec/aos-sandbox-guest/host-config-ctl";
      }
      {
        path = "/etc/systemd/system/exit.target";
        target = "poweroff.target";
      }
    ];
  }
