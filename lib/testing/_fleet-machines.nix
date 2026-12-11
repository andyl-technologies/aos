# lib/testing/_fleet-machines.nix — Fleet machine indexing, identity baking, and disk/image builds.
{
  pkgs,
  lib,
  vmLib,
}: let
  # ── MAC scheme (mirrors NixOS qemu-common.nix) ─────────────────────
  # 52:54:00:12:<vlan>:<machine>. The fleet's primary mcast NIC uses
  # vlan byte 0 (in keeping with the original convention here). The
  # interactive harness's user-mode NIC uses vlan byte 1 to keep it
  # in a distinct address range — same prefix, different vlan, no
  # accidental collision with the fleet NIC.
  zeroPad = n:
    if n > 255
    then throw "fleet: machine number ${toString n} > 255"
    else lib.optionalString (n < 16) "0" + lib.toHexString n;
  mkMac = vlan: n: "52:54:00:12:${zeroPad vlan}:${zeroPad n}";

  # ── Per-machine derivation order ───────────────────────────────────
  # Drives IP, MAC, banner ordering. `lib.imap` is the AOS lib's
  # 0-indexed iterator (lib/lists.nix:97). `debugMac` is allocated
  # whether or not interactive mode is enabled — it's cheap (string
  # interpolation only) and keeping it as a stable per-machine field
  # avoids parameterising downstream helpers on the mode.
  #
  # The guest agent reaches every fleet machine one of two ways: baked into
  # the /var seed (kernel boot + `varProvisioning = "baked"`, the default), or
  # through a test-only unit baked into the effective system for image/repart
  # boots that ship no seed. The latter references the bundled agent payload
  # directly; it is intentionally not placed in the runtime package seed,
  # because host evaluation would otherwise need a registry entry for test
  # infrastructure before the harness could establish its control channel.
  mkMachinesWithIndex = machines: let
    machineNames = builtins.attrNames machines;
  in
    lib.imap (i: mname: let
      validName =
        if builtins.match "[A-Za-z_][A-Za-z0-9_]*" mname != null
        then mname
        else throw "fleet: machine name '${mname}' must be a valid ASCII identifier ([A-Za-z_][A-Za-z0-9_]*)";
      m = machines.${validName};
      bootMode = m.bootMode or "kernel";
      varProvisioning = m.varProvisioning or "baked";
      packages = m.packages or [];
      # `baked` /var seeds the agent at build time; every other shape uses
      # the test-only unit added by `mkNewpathModule` below.
      bakesAgent = bootMode == "kernel" && varProvisioning == "baked";
      agentBundled = m.system.config.aos.packages.aos-test-agent.bundle or false;
      seedPackages = builtins.filter (package: package != "aos-test-agent") packages;
      checkedPackages =
        if bakesAgent || agentBundled
        then seedPackages
        else
          throw ''
            fleet: machine "${mname}" boots without a baked /var seed
            (bootMode = "${bootMode}", varProvisioning = "${varProvisioning}"),
            so the test guest agent payload must be bundled on its system. Set
            `aos.packages.aos-test-agent.bundle = true` on the machine's system
            (the fleet test system profiles already do).
          '';
    in {
      inherit (m) system;
      inherit bootMode varProvisioning bakesAgent;
      packages = checkedPackages;
      # `extraClosures` / `varSizeMiB` / `imageDiskMiB` default on the
      # fleet machine type, so the `or` fallbacks only matter for callers
      # bypassing fleet-spec validation.
      extraModules = m.extraModules or [];
      extraClosures = m.extraClosures or [];
      hostStoreMount = m.hostStoreMount or false;
      filterUnicast = m.filterUnicast or false;
      metadata = m.metadata or {};
      varSizeMiB = m.varSizeMiB or 256;
      imageDiskMiB = m.imageDiskMiB or 40960;
      installerMediaMiB = m.installerMediaMiB or 4096;
      extraDisks = m.extraDisks or [];
      expectAgent = m.expectAgent or true;
      memoryMiB = m.memoryMiB or 2048;
      vcpuCount = m.vcpuCount or 2;
      tpm = m.tpm or false;
      hostAliases = m.hostAliases or [];
      name = mname;
      ip = "192.168.50.${toString (i + 10)}";
      mac = mkMac 0 (i + 1);
      debugMac = mkMac 1 (i + 1);
      index = i;
    })
    machineNames;

  # /etc/hosts entries seen by every machine — every guest sees every
  # other guest by name. Test scripts use this implicitly
  # (curl http://server:8000/).
  mkHostsEntries = machinesWithIndex:
    lib.concatStringsSep "\n"
    (builtins.map (
        m:
          "${m.ip} ${m.name}"
          + lib.optionalString (m.hostAliases != [])
          " ${lib.concatStringsSep " " m.hostAliases}"
      )
      machinesWithIndex);

  # ── Per-machine identity module (baked via extendModules) ──────────
  # Bakes each machine's identity into the image.
  # Instead of delivering hostname, hosts, SSH keys, and platform test wiring
  # over a metadata channel at first boot, they are baked straight into the
  # machine image's `/etc` (the system EROFS, gen-0) by overlaying this module
  # onto the machine's already-evaluated system with `extendModules`. On the
  # initrd `aos-config-seed` leaves the per-generation `/etc` lower empty,
  # so all of `/etc` comes from this baked EROFS — exactly what these entries
  # populate. The selected image package supplies its platform-specific half.
  #
  # `bakeAgentUnit` tells the selected platform whether the mutable test disk
  # already carries the guest-agent activation.
  mkNewpathModule = {
    m,
    hostsEntries,
    bakeAgentUnit,
    sshAuthorizedKey ? null,
  }: {lib, ...}: let
    platform = m.system.config.aos.image.platform;
    platformModule =
      if platform == null
      then throw "fleet machine requires a selected image-builder ability"
      else
        platform.testMachineModule {
          inherit bakeAgentUnit sshAuthorizedKey;
          inherit (m) bootMode varProvisioning varSizeMiB debugMac ip mac;
          defaultAgentPackage = pkgs.aos-test-agent;
          inherit (pkgs) writeTextFile;
        };
  in {
    imports = [platformModule];

    aos.networking.hostName = m.name;

    environment.etc =
      {
        "hosts".text = ''
          127.0.0.1 localhost
          ${hostsEntries}
        '';
      }
      // lib.optionalAttrs (m.packages != []) {
        "packages.d/fleet-seed".text =
          lib.concatMapStrings (package: "${package}\n") m.packages;
      }
      // lib.optionalAttrs (sshAuthorizedKey != null) {
        "ssh/authorized_keys/root" = {
          text = "${sshAuthorizedKey}\n";
          mode = "0600";
        };
      };
  };

  # Bake per-machine identity and optional debug access into the effective
  # system. Used for image/kernel/initrd/disk.
  mkEffectiveSystem = {
    m,
    hostsEntries,
    sshAuthorizedKey ? null,
  }:
    m.system.extendModules {
      modules =
        [
          (mkNewpathModule {
            inherit m hostsEntries sshAuthorizedKey;
            bakeAgentUnit = !m.bakesAgent;
          })
        ]
        # A baked-/var kernel machine already carries the fleet control agent
        # as test infrastructure. Do not also activate the exposed
        # aos-test-agent package: both own aos-test-agent.service, and starting
        # the package target while multi-user.target is bringing up the baked
        # harness creates an unresolvable ordering cycle.
        ++ lib.optional (m.bakesAgent && m.system.config.aos.packages ? aos-test-agent) {
          aos.packages.aos-test-agent.bundle = lib.mkForce false;
        }
        ++ lib.optional (m.bootMode == "image") {
          # Fleet guests immediately decode these disks. Maximum compression
          # adds minutes per machine without helping their boot or assertions.
          aos.image.deliveryCompressionLevel = lib.mkDefault 1;
        }
        ++ m.extraModules;
    };

  # ── Per-machine builds ─────────────────────────────────────────────
  # `disk` is a function of `{system, extraClosures, varSizeMiB}`.
  # Nix dedups identical derivations, so two machines with matching
  # image inputs reference one disk.
  # `metadataISO` is an optional per-machine derivation containing only the
  # files explicitly declared by the test spec.
  mkMachineBuilds = {
    machinesWithIndex,
    hostsEntries,
    sshAuthorizedKey ? null,
    development ? true,
  }:
    builtins.map (
      m: let
        # Every machine bakes per-VM identity into its image /etc. A test may
        # independently attach provisioning input through the metadata channel.
        effectiveSystem = mkEffectiveSystem {inherit m hostsEntries sshAuthorizedKey;};
        compressedImage = effectiveSystem.config.system.build.image.raw;
        compressedImageName = "aos-${effectiveSystem.config.aos.system.name}.img.zst";
        imageDisk =
          pkgs.runCommand "aos-fleet-${m.name}-image-disk" {
            buildDeps = [pkgs.zstd];
          } ''
            mkdir -p "$out"
            zstd -d --sparse --no-progress \
              ${compressedImage}/${compressedImageName} \
              -o "$out/disk.img"
          '';
        metadataNames = builtins.attrNames m.metadata;
        invalidMetadataNames =
          builtins.filter
          (name: builtins.match "[A-Za-z0-9][A-Za-z0-9._-]*" name == null)
          metadataNames;
        metadataFiles =
          builtins.map
          (name: {
            inherit name;
            source = pkgs.writeTextFile {
              name = "aos-fleet-${m.name}-metadata-${name}";
              text = m.metadata.${name};
              destination = "/value";
            };
          })
          metadataNames;
        # Installer media carries host.nix on its own AOS-META partition; a
        # second AOS-META device would make first boot refuse both.
        installerHostConfiguration =
          if metadataNames == []
          then null
          else if metadataNames == ["host.nix"]
          then "${pkgs.writeTextFile {
            name = "aos-fleet-${m.name}-host-nix";
            text = m.metadata."host.nix";
            destination = "/host.nix";
          }}/host.nix"
          else
            throw ''
              fleet: installer machine "${m.name}" supports only host.nix
              metadata; it is placed on the installer media.
            '';
        installerMedia = lib.build.installerMedia {
          system = effectiveSystem;
          hostConfiguration = installerHostConfiguration;
        };
        installerDisk = {
          serial = "aos-installer";
          sizeMiB = m.installerMediaMiB;
          source = "${installerMedia}/aos-${effectiveSystem.config.aos.system.name}-installer.img";
          interface = "usb";
          removable = true;
          readOnly = false;
        };
        metadataISO =
          if m.bootMode == "installer"
          then null
          else if invalidMetadataNames != []
          then
            throw ''
              fleet: machine "${m.name}" has invalid metadata file names:
              ${lib.concatStringsSep ", " invalidMetadataNames}
              Metadata entries must be plain file names containing only
              letters, digits, dot, underscore, and hyphen.
            ''
          else if metadataFiles == []
          then null
          else
            pkgs.runCommand "aos-fleet-${m.name}-metadata" {
              buildDeps = [pkgs.libisoburn];
            } ''
              mkdir -p "$out/tree"
              ${lib.concatMapStringsSep "\n" (file: ''
                  cp ${file.source}/value "$out/tree/${file.name}"
                '')
                metadataFiles}
              ${pkgs.libisoburn}/bin/xorriso -as mkisofs \
                -V AOS-META \
                -o "$out/metadata.iso" \
                "$out/tree"
            '';
        resolvedExtraDisks =
          builtins.map
          (disk:
            disk
            // {
              source =
                if builtins.isFunction disk.source
                then disk.source effectiveSystem
                else disk.source;
            })
          m.extraDisks;
      in
        {
          inherit (m) name ip mac debugMac index packages bootMode tpm varProvisioning varSizeMiB memoryMiB vcpuCount expectAgent hostStoreMount filterUnicast;
          extraDisks =
            resolvedExtraDisks
            ++ lib.optional (m.bootMode == "installer") installerDisk;
          inherit metadataISO;
          system = effectiveSystem;
          kernelParams = effectiveSystem.config.aos.image.platform.testKernelParams;
        }
        // (
          if m.bootMode == "image"
          then {
            inherit (m) imageDiskMiB;
            image = imageDisk;
            imageName = "disk.img";
          }
          else if m.bootMode == "installer"
          then {
            inherit (m) imageDiskMiB;
            inherit installerMedia;
          }
          else {
            kernel = effectiveSystem.config.system.build.kernel;
            initrd = effectiveSystem.config.system.build.initrd;
            disk = vmLib.mkTestDisk {
              system = effectiveSystem;
              inherit development;
              inherit (m) extraClosures varSizeMiB varProvisioning;
              # The AOS-META transport obtains operator input only from
              # host.nix; facts and signatures alone still select fallback.
              provisioningSource =
                if m.metadata ? "host.nix"
                then "operator"
                else "fallback";
            };
          }
        )
    )
    machinesWithIndex;
in {
  inherit mkMachinesWithIndex mkHostsEntries mkMachineBuilds;
}
