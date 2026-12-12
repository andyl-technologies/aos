##! modules/base/build.nix — System build outputs module
##!
##! Declares the core options that the image builder and deploy bundle depend on:
##!   - environment.systemPackages  — runtime packages accumulated by all modules
##!   - environment.etc             — files to install in /etc
##!   - system.build.toplevel       — the top-level system derivation
##!   - system.build.kernel         — the kernel derivation
##!   - system.build.initrd         — the initrd derivation
##!
##! The selected manager package projects its filesystem entries, executable
##! scripts, ownership, and opaque build output through `aos.manager.selected`.
##! This module incorporates that projection without importing the concrete
##! manager renderer.
{
  config,
  pkgs,
  lib,
  ...
}: let
  bootArtifactContract = pkgs.runCommand "aos-systemd-boot-artifact-contract" {} ''
    mkdir -p "$out"
    ${lib.optionalString (config.aos.apm.healthScript != null) ''
      install -m 0555 ${config.aos.apm.healthScript} "$out/health"
    ''}
    ${pkgs.jq}/bin/jq -n --arg health "$out/health" --argjson enabled ${
      if config.aos.apm.healthScript != null
      then "true"
      else "false"
    } '{
      schema:"aos.systemd.boot-artifact-contract/v1",
      "health-executable":(if $enabled then $health else null end),
      "health-arguments":[]
    }' > "$out/contract.json"
  '';
  etcTrees = config.aos.filesystems.etcTrees;
  treeTargets = builtins.map (entry: entry.target) etcTrees;
  uniqueTreeTargets = lib.unique treeTargets;
  uniquePackages = lib.uniqueBy (package: builtins.toString package);
  etcTreeEntries =
    if builtins.length treeTargets != builtins.length uniqueTreeTargets
    then throw "filesystem tree definitions must use distinct /etc target paths"
    else
      builtins.listToAttrs (builtins.map (entry: {
          name = entry.target;
          value.source = entry.source;
        })
        etcTrees);
  managerConfiguration = config.aos.manager.selected.configuration;
  managerFileEntries = lib.mapAttrs (_: entry:
    if entry.kind == "text"
    then {inherit (entry) text mode;}
    else {
      source = entry.target;
      mode = "direct-symlink";
    })
  managerConfiguration.filesystemEntries;
  managerConfigurationOutput = managerConfiguration.buildOutput {
    inherit (pkgs) runCommand writeTextFile;
  };
  managerInitrd = managerConfiguration.buildInitrd {
    inherit (pkgs) mkDerivation runCommand writeTextFile;
    inherit (pkgs) ociTools;
    packageSet = pkgs;
    buildTools = {
      inherit
        (pkgs.buildPackages)
        aos-ability-contract-validator
        coreutils
        findutils
        gzip
        jq
        mkDerivation
        tar
        ;
      packageRuntime = pkgs.buildPackages.aos.packageRuntime;
    };
    targetPlatform = {
      inherit (pkgs.stdenv.hostPlatform.constraints) os cpu abi features;
    };
  };
in {
  imports = [
    ./_etc.nix
    ./_filesystem-tree-options.nix
  ];

  options = {
    ## Packages that appear in the system profile PATH.
    environment.systemPackages = lib.mkOption {
      type = lib.types.listOf lib.types.package;
      default = [];
      apply = uniquePackages;
      description = ''
        The set of packages that appear in the system profile. These packages
        are made available in the system PATH and are included in the Nix store
        closure of the system toplevel.
      '';
    };

    # Concrete manager packages own their typed configuration option trees.

    system.build = {
      ## The top-level system derivation (image builder entry point).
      toplevel = lib.mkOption {
        type = lib.types.package;
        description = ''
          The top-level system derivation. Contains /etc, systemd units,
          and symlinks to all system packages. This is what the image builder
          and update system reference.
        '';
      };

      ## The boot contract retained by native image generations.
      bootArtifactContract = lib.mkOption {
        type = lib.types.package;
        readOnly = true;
        internal = true;
        description = "Immutable image-owned boot contract with the authored site health executable.";
      };

      ## The kernel artifact selected by the system composition.
      kernel = lib.mkOption {
        type = lib.types.package;
        description = "The kernel package selected by the system composition.";
      };

      ## The initrd derivation providing initrd.img.
      initrd = lib.mkOption {
        type = lib.types.package;
        description = "The initrd derivation providing initrd.img.";
      };

      managerConfiguration = lib.mkOption {
        type = lib.types.package;
        readOnly = true;
        internal = true;
        description = "Single package-owned materialization of the selected manager configuration.";
      };

      ## Colon-joined PATH derived from `environment.systemPackages`.
      systemPath = lib.mkOption {
        type = lib.types.str;
        readOnly = true;
        description = ''
          The system PATH built by joining `bin` and `sbin` directories of
          every package in `environment.systemPackages`. Other modules (PAM
          environment, /etc/profile) reference this so a single source of
          truth governs the system search path.
        '';
      };
    };
  };

  config = lib.mkMerge [
    {
      environment.etc = managerFileEntries;
    }
    {
      environment.etc =
        etcTreeEntries
        // {
          "systemd/system".source = "${managerConfigurationOutput}/systemd-units";
        };
    }
    {
      system.build.initrd = managerInitrd.artifact;
      system.build.managerConfiguration = managerConfigurationOutput;

      # Enforce `config.assertions` and surface `config.warnings` at
      # `system.build.toplevel` construction time. Matches the nixpkgs
      # convention (`nixos/modules/system/activation/top-level.nix`):
      # a broken config is still inspectable via `config.*` — only
      # forcing `system.build.toplevel` triggers the assertion throw,
      # which lets `aos repl` / `aos show` / debugging tools still work
      # on a config that would refuse to build.
      system.build.toplevel = let
        failedAssertions = builtins.filter (a: !a.assertion) config.assertions;
        assertionCheck =
          if failedAssertions == []
          then null
          else
            throw ''
              Failed assertions:
              ${lib.concatStringsSep "\n" (builtins.map (a: "  - ${a.message}") failedAssertions)}
            '';
        # Emit every warning via `builtins.trace` in a single fold. The
        # trace writes to stderr during evaluation and returns its second
        # argument unchanged, so the chain produces a sentinel value we
        # can `seq` against the derivation construction.
        warningTrace = builtins.foldl' (acc: w: builtins.trace "warning: ${w}" acc) null config.warnings;
      in
        # `seq` forces both sides of the checks before the derivation
        # is constructed. If `assertionCheck` throws, the toplevel
        # derivation is never built.
        builtins.seq assertionCheck (
          builtins.seq warningTrace (pkgs.mkDerivation {
            name = "aos-system-toplevel";
            src = null;

            buildDeps = [pkgs.coreutils pkgs.jq];

            phases = [
              {
                name = "build-toplevel";
                # Named-output layout per spec v12 §1. No more
                # `${toplevel}/etc` tree — the system /etc content lives
                # entirely in the composefs metadata image plus basedir,
                # mounted as the bottom lower of the /etc overlay at
                # boot. Consumers read named-output paths directly:
                #   etc-metadata.erofs, etc-basedir/, etc-dump,
                #   systemd-units/, os-release,
                #   meta/{package-name,version}, kernel, initrd.
                script = ''
                  mkdir -p $out/meta $out/nix-support

                  ln -sfn ${config.system.build.etcMetadataImage} $out/etc-metadata.erofs
                  ln -sfn ${config.system.build.etcBasedir} $out/etc-basedir
                  ln -sfn ${config.system.build.etcDump} $out/etc-dump
                  for managerEntry in ${managerConfigurationOutput}/*; do
                    ln -sfn "$managerEntry" "$out/''${managerEntry##*/}"
                  done
                  ln -sfn ${config.environment.etc."os-release".source} $out/os-release
                  ln -sfn ${config.system.build.kernel} $out/kernel
                  ln -sfn ${config.system.build.initrd} $out/initrd
                  ln -sfn ${lib.packageModuleLibrary} $out/module-library
                  # These inputs inherit the image's authenticated authority.
                  ln -sfn ${config.system.build.hostDeploymentBundle} $out/host-deployment
                  ln -sfn ${config.system.build.initrdDeploymentBundle} $out/initrd-deployment
                  ${lib.optionalString (config.aos.apm.drainScript != null) ''
                    ln -sfn ${config.aos.apm.drainScript} $out/drain
                  ''}
                  ${lib.optionalString (config.aos.apm.healthScript != null) ''
                    ln -sfn ${config.aos.apm.healthScript} $out/health
                  ''}

                  # Resolve trusted booted-image commands through the immutable
                  # rootfs command farm. The absolute target deliberately adds no
                  # package closure to the toplevel; early boot authenticates the
                  # target and every rollout command before publishing
                  # `/run/current-system`.
                  ln -s /usr $out/sw

                  # `aos-seed-profiles.service` reads these on first boot
                  # to populate `state.json`. Plain text — `read_meta`
                  # in the service script strips the trailing newline.
                  printf '%s' ${lib.escapeShellArg (toString bootArtifactContract)} > $out/meta/boot-artifact-contract
                  ${lib.optionalString ((config.system.build.bootMetadataBinding or null) != null) ''
                    printf '%s' ${lib.escapeShellArg "${config.system.build.bootMetadataBinding}/binding.json"} > $out/meta/boot-metadata-binding
                  ''}
                  printf '%s' "${pkgs.systemd.handlers}/bin/aos-systemd-image-stage" > $out/meta/image-stage-executable
                  printf '%s' ${lib.escapeShellArg config.aos.boot.substrateServices.initrdStateDirectory} > $out/meta/initrd-state-directory
                  printf '%s' ${lib.escapeShellArg config.aos.boot.storageServices.transactionStorageRoot} > $out/meta/initrd-storage-root
                  printf '%s' "${config.aos.system.name}" > $out/meta/package-name
                  printf '%s' "${config.aos.system.version}" > $out/meta/version
                  printf '%s' "${config.aos.system.stateVersion}" > $out/meta/state-version
                  printf '%s' "${pkgs.aos.packageRuntime}" > $out/meta/native-executor-ref
                  ${pkgs.jq}/bin/jq -e --arg library ${lib.escapeShellArg (toString lib.packageModuleLibrary)} '
                    [.roots[] | select(.storePath == $library)] |
                    if length == 1 then .[0] | {store_path:.storePath,nar_hash:.narHash,nar_size:.narSize}
                    else error("native module library absent from admitted image closure") end
                  ' ${config.system.build.hostDeploymentBundle}/admission.json > $out/meta/module-library.json
                  printf '%s' ${lib.escapeShellArg "${config.system.build.hostDeploymentBundle}/evaluation.json"} > $out/meta/evaluation-descriptor
                  printf '%s' ${lib.escapeShellArg (
                    if config.aos.image.platform == null
                    then ""
                    else config.aos.image.platform.normalArtifactPath
                  )} > $out/meta/uki-path
                  printf '%s' ${lib.escapeShellArg config.aos.filesystems.espDevice} > $out/meta/esp-device
                  printf '%s\n' ${lib.escapeShellArg (builtins.toJSON {
                    backend = config.aos.boot.storage.backend;
                    espDevices = config.aos.boot.storage.espDevices;
                    devices = config.aos.boot.storage.resolvedDevices;
                  })} > $out/meta/boot-storage.json

                  # Closure tracking: list every systemPackage as a
                  # /nix/store path so Nix's reference scanner pulls
                  # them into the toplevel's closure (and thereby the
                  # rootfs's, via `allClosures = [toplevel kernel] ++
                  # extraClosures` in lib/build/rootfs.nix).
                  ${lib.concatStringsSep "\n" (
                    builtins.map (
                      p: "echo ${builtins.toString p} >> $out/nix-support/system-packages"
                    )
                    config.environment.systemPackages
                  )}
                '';
              }
            ];

            meta = {
              description = "AOS system toplevel";
            };
          })
        );

      system.build.kernel = config.aos.kernel.packageRoot;
      system.build.bootArtifactContract = bootArtifactContract;
      system.build.systemPath =
        "/run/wrappers/bin:"
        + lib.makeBinPath config.environment.systemPackages
        + ":"
        + lib.makeSearchPath "sbin" config.environment.systemPackages;

      environment.etc."profile".text = import ../../pkgs/system/_aos-host-policy/profile-text.nix {
        inherit lib;
        path = config.system.build.systemPath;
      };

      environment.etc."bashrc".text = import ../../pkgs/system/_aos-host-policy/bashrc-text.nix {
        inherit lib;
        fzf = pkgs.fzf;
      };
      environment.etc."inputrc".text = import ../../pkgs/system/_aos-host-policy/inputrc-text.nix;

      # The exactly selected manager package contributes `system.build.initrd`.
    }
  ];
}
