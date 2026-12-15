##! Qualifies real archives and their exact native deployment attachments.
{
  pkgs,
  lib,
  mkSystem,
}: let
  fixtureAuthorities = {pkgs, ...}: {
    aos.profiles.canonicalRelease = {
      enable = true;
      publicAuthorities = {
        secureBootCertificate = "${pkgs.secure-boot-test-keys}/db.crt";
        moduleSigningCertificate = "${pkgs.secure-boot-test-keys}/modsign.crt";
        pcrPolicyKey = "${pkgs.secure-boot-test-keys}/pcr.pem";
        firmwareEnrollment = "${pkgs.secure-boot-test-keys}";
      };
    };
    aos.boot.initrd.packageRoots = [pkgs.coreutils pkgs.coreutils];
    aos.boot.initrd.nonPackageRuntimeArtifacts = [
      (builtins.toString pkgs.coreutils)
      (builtins.toString pkgs.coreutils)
    ];
  };
  system = mkSystem {modules = [../../systems/server.nix fixtureAuthorities];};
  initrd = system.config.system.build.initrd;
  initrdClosure = (lib.build.closureInfo {inherit pkgs;}) {
    rootPaths = [initrd];
    pname = "aos-initrd-retained-closure";
  };
  assembly = system.config.system.build.unsignedImageAssembly;
  rootPaths = map builtins.toString system.config.aos.boot.initrd.packageRoots;
  runtimeRoots = system.config.aos.boot.initrd.runtimeRoots;
  earlyFiles = lib.filterAttrs (_: entry: entry.kind == "text") system.config.aos.manager.selected.configuration.filesystemEntries;
  imageContent = system.config.system.build.etcBasedir;
  imageMetadata = system.config.system.build.etcDump;
  configurationLowerEffect = builtins.hashString "sha256" (
    builtins.toJSON system.config.aos.abilities.configurationLower.operations.install.effects.image.contract.identity
  );
  imageCommands = [
    {
      name = "mount";
      package = pkgs.util-linux;
      member = "bin/mount";
    }
    {
      name = "umount";
      package = pkgs.util-linux;
      member = "bin/umount";
    }
    {
      name = "blkid";
      package = pkgs.util-linux;
      member = "sbin/blkid";
    }
    {
      name = "getent";
      package = pkgs.glibc-tools;
      member = "bin/getent";
    }
    {
      name = "apm";
      package = pkgs.aos.apm;
      member = "bin/apm";
    }
  ];
  imageCommandChecks = lib.concatMapStringsSep "\n" (command: let
    target = "${command.package}/${command.member}";
    retained = "root-tree/usr/lib/aos/nix/store/${baseNameOf (builtins.toString command.package)}/${command.member}";
  in "check_image_command ${lib.escapeShellArg command.name} ${lib.escapeShellArg target} ${lib.escapeShellArg retained}")
  imageCommands;
  earlyFileChecks = lib.concatStringsSep "\n" (lib.mapAttrsToList (path: entry: let
    retained = "root-tree/usr/lib/aos/nix/store/${baseNameOf (builtins.toString imageContent)}/${path}";
    sourcePath = system.config.environment.etc.${path}.source;
    mode = "10" + (lib.optionalString (builtins.stringLength entry.mode == 3) "0") + entry.mode;
  in "check_early_file ${lib.escapeShellArg retained} ${lib.escapeShellArg sourcePath} ${lib.escapeShellArg "/${path}"} ${lib.escapeShellArg mode}")
  earlyFiles);
in
  assert assembly != null;
  assert builtins.all (command:
    builtins.elem (builtins.toString command.package)
    (map builtins.toString system.config.environment.systemPackages))
  imageCommands;
  assert builtins.length (builtins.filter (path: path == builtins.toString pkgs.coreutils) rootPaths) == 1;
  assert builtins.length (builtins.filter (path: path == builtins.toString pkgs.coreutils) runtimeRoots) == 1;
  assert !(builtins.elem (builtins.toString pkgs.linux) runtimeRoots);
  assert !(builtins.elem (builtins.toString pkgs.aos) runtimeRoots);
  assert builtins.all (path: let
    entry = system.config.environment.etc.${path};
    expected = earlyFiles.${path};
  in
    entry.text == expected.text && entry.mode == expected.mode && entry.uid == 0 && entry.gid == 0)
  (builtins.attrNames earlyFiles);
    pkgs.mkDerivation {
      pname = "aos-initrd-native-contract-check";
      version = "1";
      src = null;
      buildDeps = [assembly imageContent imageMetadata initrdClosure pkgs.aos.testSupport pkgs.coreutils pkgs.diffutils pkgs.gawk pkgs.jq pkgs.libarchive pkgs.erofs-utils pkgs.python3 pkgs.zstd];
      outputChecks.out = {};
      exportReferencesGraph.initrd = [initrd];
      phases = [
        {
          name = "check";
          script =
            builtins.replaceStrings
            ["@IMAGE_COMMAND_CHECKS@" "@EARLY_FILE_CHECKS@"]
            [imageCommandChecks earlyFileChecks]
            (
              ''
                initrd=${lib.escapeShellArg (builtins.toString initrd)}
                initrd_closure=${lib.escapeShellArg (builtins.toString initrdClosure)}
                assembly=${lib.escapeShellArg (builtins.toString assembly)}
                image_metadata=${lib.escapeShellArg (builtins.toString imageMetadata)}
                jq_bin=${lib.escapeShellArg "${pkgs.jq}/bin/jq"}
                cmp_bin=${lib.escapeShellArg "${pkgs.diffutils}/bin/cmp"}
                awk_bin=${lib.escapeShellArg "${pkgs.gawk}/bin/awk"}
                zstd_bin=${lib.escapeShellArg "${pkgs.zstd}/bin/zstd"}
                bsdtar_bin=${lib.escapeShellArg "${pkgs.libarchive}/bin/bsdtar"}
                fsck_erofs_bin=${lib.escapeShellArg "${pkgs.erofs-utils}/bin/fsck.erofs"}
                python3_bin=${lib.escapeShellArg "${pkgs.python3}/bin/python3"}
                fixture_bin=${lib.escapeShellArg "${pkgs.aos.testSupport}/bin/aos-release-fleet-fixture"}
                glibc_dev=${lib.escapeShellArg (builtins.toString pkgs.glibc.dev)}
                module_hardlinks_script=${lib.escapeShellArg "${./_initrd-module-hardlinks.py}"}
                module_tree=${lib.escapeShellArg system.config.aos.kernel.selected.configuration.moduleTree}
                native_contract_script=${lib.escapeShellArg "${./_initrd-native-contract.py}"}
                configuration_lower_effect=${lib.escapeShellArg configurationLowerEffect}
                package_runtime=${lib.escapeShellArg (builtins.toString pkgs.aos.packageRuntime)}
                boot_metadata_binding=${lib.escapeShellArg "${system.config.system.build.bootMetadataBinding}/binding.json"}
                linux_pkg=${lib.escapeShellArg (builtins.toString pkgs.linux)}
                aos_pkg=${lib.escapeShellArg (builtins.toString pkgs.aos)}
                qemu_pkg=${lib.escapeShellArg (builtins.toString pkgs.qemu)}
              ''
              + builtins.readFile ./_initrd-stage-contract-check.sh
            );
        }
      ];
    }
