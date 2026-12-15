##! pkgs/system/_systemd-abilities/platform/_initrd-builder.nix — Tier-ii systemd initrd builder
##!
##! Builds a zstd-compressed cpio initramfs from pure Nix-store paths —
##! no VM, no losetup. The archive is assembled from a directory tree
##! populated from:
##!
##!   1. The full runtime closure of each initrd package (bash, coreutils,
##!      cryptsetup, e2fsprogs, kmod, systemd, util-linux) copied
##!      under /nix/store/. Store RPATHs make ld.so happy without any
##!      ELF-walking or rpath rewriting.
##!   2. `/bin/<name>` symlinks into those closures so systemd units and
##!      ExecStart paths can reference short names when needed.
##!   3. The active kernel's module tree at /lib/modules/<ver>/.
##!   4. `/etc/modules-load.d/initrd.conf` listing `aos.boot.initrd.loadModules`.
##!   5. Empty `/etc/fstab` (root device comes from the kernel cmdline
##!      `root=` parameter; the fstab generator processes it).
##!   6. Minimal `/etc/{os-release,initrd-release,passwd,group,shadow}`.
##!   7. Upstream systemd initrd units symlinked from ${systemd}/lib/systemd/
##!      system/ into /etc/systemd/system/. (AOS systemd ships units at
##!      lib/systemd/system/, while generateUnits renders the package-owned
##!      image bootstrap unit declarations.)
##!   8. The output of `generateUnits` for the rendered initrd units —
##!      `boot.initrd.systemd.services` etc. resolved through the stage-1
##!      ToUnit renderers.
##!   9. The exact native initrd transaction, selected package closure, and
##!      trusted artifact manifest authenticated by the verified image.
##! Arguments:
##!   pkgs          — AOS package set
##!   lib           — AOS library
##!   kernel        — exact selected kernel projection
##!   loadModules — list of module names for /etc/modules-load.d/initrd.conf
##!   initrdUnits   — derivation whose output is the rendered
##!                   /etc/systemd/system directory (from generateUnits)
##!   initrdRuntimeRoots — canonical store paths whose closures are copied
##!                   into the initrd and exposed on its interactive PATH.
##!   initrdNetworkDir — native network bootstrap directory containing
##!                   rendered systemd-networkd `.network` files; copied into
##!                   /etc/systemd/network/. Null/absent ⇒ no networkd config.
##!   deploymentBundle — immutable native transaction and admission inputs.
##!   registration — exact Nix registration stream for the copied closure.
##!
##! Output: $out/initrd.img (zstd-compressed newc cpio archive)
{
  lib,
  mkDerivation,
  diffutils,
  runtimePackages,
  kernel,
  kernelModulePackages ? [],
  firmwarePackages ? [],
  loadModules,
  initrdUnits,
  initrdRuntimeRoots,
  initrdNetworkDir ? null,
  handoff,
  accountSeed,
  deploymentBundle,
  registration,
  maskedUnits ? [],
  validateBootIdentity ? false,
}: let
  kernelPackage = kernel.package;
  kernelModuleTree =
    if kernel.configuration.moduleTree == null
    then throw "systemd initrd requires a selected kernel module tree"
    else kernel.configuration.moduleTree;
  kernelRelease = kernel.configuration.release;
  inherit
    (runtimePackages)
    bash
    coreutils
    cpio
    cryptsetup
    e2fsprogs
    findutils
    gawk
    gptfdisk
    grep
    iproute2
    jq
    kmod
    less
    nix
    systemd
    util-linux
    zstd
    ;
  dependencyRoots =
    [
      {
        kind = "kernel";
        store_path = "${kernelPackage}";
        available_stage = "build";
      }
      {
        kind = "unit-configuration";
        store_path = "${initrdUnits}";
        available_stage = "build";
      }
    ]
    ++ lib.optional (initrdNetworkDir != null) {
      kind = "network-configuration";
      store_path = "${initrdNetworkDir}";
      available_stage = "build";
    }
    ++ map (package: {
      kind = "runtime-package";
      store_path = "${package}";
      available_stage = "initrd";
    })
    initrdRuntimeRoots
    ++ map (package: {
      kind = "kernel-module-package";
      store_path = "${package}";
      available_stage = "build";
    })
    kernelModulePackages
    ++ map (package: {
      kind = "firmware-package";
      store_path = "${package}";
      available_stage = "build";
    })
    firmwarePackages;

  # Short /bin/<name> symlinks. A binary only needs to appear here if an
  # initrd unit (or a script invoked by one) references it as `/bin/foo`
  # rather than as an absolute store path. Keep it conservative — the
  # store paths work anywhere.
  initrdBinaries = [
    {
      pkg = nix;
      bin = "nix-instantiate";
      src = "bin";
    }
    {
      pkg = util-linux;
      bin = "prlimit";
      src = "bin";
    }
    {
      pkg = bash;
      bin = "bash";
      src = "bin";
    }
    {
      pkg = bash;
      bin = "sh";
      src = "bin";
    }
    {
      pkg = coreutils;
      bin = "cat";
      src = "bin";
    }
    {
      pkg = coreutils;
      bin = "cp";
      src = "bin";
    }
    {
      pkg = coreutils;
      bin = "ln";
      src = "bin";
    }
    {
      pkg = coreutils;
      bin = "ls";
      src = "bin";
    }
    {
      pkg = coreutils;
      bin = "mkdir";
      src = "bin";
    }
    {
      pkg = coreutils;
      bin = "mv";
      src = "bin";
    }
    {
      pkg = coreutils;
      bin = "rm";
      src = "bin";
    }
    {
      pkg = coreutils;
      bin = "test";
      src = "bin";
    }
    {
      pkg = coreutils;
      bin = "touch";
      src = "bin";
    }
    {
      pkg = coreutils;
      bin = "sleep";
      src = "bin";
    }
    {
      pkg = util-linux;
      bin = "mount";
      src = "bin";
    }
    {
      pkg = util-linux;
      bin = "umount";
      src = "bin";
    }
    {
      pkg = util-linux;
      bin = "blkid";
      src = "sbin";
    }
    {
      pkg = util-linux;
      bin = "lsblk";
      src = "bin";
    }
    {
      pkg = util-linux;
      bin = "sfdisk";
      src = "sbin";
    }
    {
      pkg = util-linux;
      bin = "mkswap";
      src = "sbin";
    }
    {
      pkg = util-linux;
      bin = "swapon";
      src = "sbin";
    }
    {
      pkg = iproute2;
      bin = "ip";
      src = "sbin";
    }
    {
      pkg = kmod;
      bin = "modprobe";
      src = "sbin";
    }
    {
      pkg = kmod;
      bin = "insmod";
      src = "sbin";
    }
    {
      pkg = kmod;
      bin = "lsmod";
      src = "sbin";
    }
    {
      pkg = e2fsprogs;
      bin = "mkfs.ext4";
      src = "sbin";
    }
    {
      pkg = e2fsprogs;
      bin = "resize2fs";
      src = "sbin";
    }
    {
      pkg = e2fsprogs;
      bin = "e2fsck";
      src = "sbin";
    }
    {
      pkg = cryptsetup;
      bin = "cryptsetup";
      src = "sbin";
    }
    {
      pkg = gptfdisk;
      bin = "sgdisk";
      src = "sbin";
    }
  ];

  # Upstream systemd units imported from ${systemd}/lib/systemd/system/
  # into the initrd's /etc/systemd/system/. AOS's generateUnits cannot
  # fold these in for type=initrd (it looks under example/systemd/,
  # which AOS does not populate), so the builder symlinks them manually.
  # Any unit listed here must exist in the systemd package — the builder
  # fails if one is missing.
  initrdUpstreamUnits = [
    "initrd.target"
    "initrd-fs.target"
    "initrd-root-fs.target"
    "initrd-root-device.target"
    "initrd-usr-fs.target"
    "initrd-switch-root.target"
    "initrd-switch-root.service"
    "initrd-cleanup.service"
    "initrd-parse-etc.service"
    # sysroot.mount is NOT shipped as a static unit — it is synthesized
    # at runtime by systemd-fstab-generator from /etc/fstab (see the
    # fstab entry the builder writes above).
    "systemd-udevd.service"
    "systemd-udevd-control.socket"
    "systemd-udevd-kernel.socket"
    "systemd-udev-trigger.service"
    "systemd-udev-settle.service"
    "systemd-modules-load.service"
    "systemd-tmpfiles-setup.service"
    "systemd-tmpfiles-setup-dev.service"
    "systemd-journald.service"
    "systemd-journald.socket"
    "systemd-journald-dev-log.socket"
    "systemd-sysctl.service"
    "sysinit.target"
    "basic.target"
    "local-fs.target"
    "local-fs-pre.target"
    "paths.target"
    "slices.target"
    "sockets.target"
    "timers.target"
    "swap.target"
    "emergency.target"
    "emergency.service"
    "rescue.target"
    "rescue.service"
    "breakpoint-pre-switch-root.service"
    "breakpoint-pre-mount.service"
    "breakpoint-pre-basic.service"
    "breakpoint-pre-udev.service"
    "debug-shell.service"
    "kmod-static-nodes.service"
    "systemd-ask-password-console.path"
    "systemd-ask-password-console.service"
    # Stage-1 networking for metadata fetch on cloud platforms.
    # The aos-metadata-network gate issues a
    # blocking `systemctl start network-online.target` only when the detector
    # flags a network-dependent platform; these units are the closure it pulls.
    "network-pre.target"
    "network.target"
    "network-online.target"
    "systemd-networkd.service"
    "systemd-networkd.socket"
    "systemd-networkd-wait-online.service"
  ];

  # Systemd generators that must be present in the initrd so fstab-based
  # sysroot.mount synthesis works and auto-discovery kicks in.
  initrdGenerators = [
    "systemd-fstab-generator"
    "systemd-gpt-auto-generator"
  ];

  # Render the (pkg, binary, src) triples as TAB-delimited `<src>\t<name>` lines
  # consumed by `_populate-initrd-closure.sh`.
  initrdBinaryMap =
    lib.concatMapStringsSep "\n" (e: "${e.pkg}/${e.src}/${e.bin}\t${e.bin}")
    initrdBinaries;

  modulesLoadConf = lib.concatStringsSep "\n" loadModules;

  completionUnit = handoff.realization.completion_unit.unit_name;
  requiredUnits = builtins.map (unit: unit.unit_name) handoff.realization.required_units;
  stageInputPaths = handoff.paths.initrd;
  stageBundleDestination = "root" + stageInputPaths.bundle;
  stageBundleParent = "root" + builtins.dirOf stageInputPaths.bundle;

  interactivePath = lib.concatStringsSep ":" (
    (map (p: "${p}/bin") initrdRuntimeRoots)
    ++ (map (p: "${p}/sbin") initrdRuntimeRoots)
    ++ ["/bin" "/sbin"]
  );
  initrdArchive = mkDerivation {
    name = "aos-initrd-archive";
    src = null;

    buildDeps = [
      cpio
      zstd
      coreutils
      diffutils
      findutils
      gawk
      jq
    ];

    # Catalogs inside the compressed image name available outputs that are
    # not runtime roots. A compressed hash can accidentally survive Nix's
    # byte scanner; retain dependencies explicitly in the public wrapper.
    outputChecks.out = {};
    unsafeDiscardReferences.out = true;
    dontStrip = true;
    dontNukeRefs = true;

    phases = [
      {
        name = "populate";
        script = ''
          AOS_REGISTRATION=${registration} \
          AOS_SYSTEMD=${systemd} \
          AOS_INITRD_BINARIES=${lib.escapeShellArg initrdBinaryMap} \
          AOS_KERNEL_MODULE_TREE=${kernelModuleTree} \
          AOS_KERNEL_RELEASE=${lib.escapeShellArg kernelRelease} \
          AOS_KERNEL_MODULE_PACKAGES=${lib.escapeShellArg (lib.concatStringsSep " " (map toString kernelModulePackages))} \
          AOS_KMOD=${kmod} \
          AOS_SHARE_KERNEL_MODULES_SH=${./share-kernel-modules.sh} \
          AOS_FIRMWARE_PACKAGES=${lib.escapeShellArg (lib.concatStringsSep " " (map toString firmwarePackages))} \
          "$CONFIG_SHELL" ${./_populate-initrd-closure.sh}

          AOS_SYSTEMD=${systemd} \
          AOS_MODULES_LOAD_CONF=${lib.escapeShellArg modulesLoadConf} \
          AOS_STAGE_BUNDLE_PARENT=${lib.escapeShellArg stageBundleParent} \
          AOS_STAGE_BUNDLE_DESTINATION=${lib.escapeShellArg stageBundleDestination} \
          AOS_DEPLOYMENT_BUNDLE=${deploymentBundle} \
          AOS_REGISTRATION=${registration} \
          AOS_INTERACTIVE_PATH=${lib.escapeShellArg interactivePath} \
          AOS_UPSTREAM_UNITS=${lib.escapeShellArg (lib.concatStringsSep " " initrdUpstreamUnits)} \
          AOS_INITRD_GENERATORS=${lib.escapeShellArg (lib.concatStringsSep " " initrdGenerators)} \
          AOS_VALIDATE_BOOT_IDENTITY=${
            if validateBootIdentity
            then "1"
            else "0"
          } \
          AOS_INITRD_UNITS=${initrdUnits} \
          AOS_INITRD_NETWORK_DIR=${
            if initrdNetworkDir != null
            then "${initrdNetworkDir}"
            else ""
          } \
          AOS_MASKED_UNITS=${lib.escapeShellArg (lib.concatStringsSep " " maskedUnits)} \
          AOS_COMPLETION_UNIT=${lib.escapeShellArg completionUnit} \
          AOS_REQUIRED_UNITS=${lib.escapeShellArg (lib.concatStringsSep " " requiredUnits)} \
          AOS_CHECK_HANDOFF_UNITS_SH=${./_check-initrd-handoff-units.sh} \
          AOS_PACKAGE_MODULE_LIBRARY=${lib.packageModuleLibrary} \
          AOS_JQ=${jq}/bin/jq \
          "$CONFIG_SHELL" ${./_populate-initrd-etc-and-units.sh}
        '';
      }
      {
        name = "seed-accounts";
        script = ''
          # Preserve the complete native seed texts exactly: an extra newline
          # creates an empty account row rejected by the identity provider.
          printf '%s' ${lib.escapeShellArg accountSeed.passwd} > root/etc/passwd
          printf '%s' ${lib.escapeShellArg accountSeed.group} > root/etc/group
          printf '%s' ${lib.escapeShellArg accountSeed.shadow} > root/etc/shadow
          # The archive assigns uid 0; the builder needs read access for cpio.
          chmod 0600 root/etc/shadow
        '';
      }
      {
        name = "create-cpio";
        script = ''
          out="$out" \
          AOS_FIND=${findutils}/bin/find \
          AOS_SORT=${coreutils}/bin/sort \
          AOS_JQ=${jq}/bin/jq \
          AOS_TARGET_SYSTEM=${lib.escapeShellArg kernel.targetPlatform.system} \
          AOS_KERNEL_RELEASE=${lib.escapeShellArg kernelRelease} \
          AOS_DEPENDENCY_ROOTS_JSON=${lib.escapeShellArg (builtins.toJSON dependencyRoots)} \
          AOS_LOAD_MODULES_JSON=${lib.escapeShellArg (builtins.toJSON loadModules)} \
          AOS_MASKED_UNITS_JSON=${lib.escapeShellArg (builtins.toJSON maskedUnits)} \
          AOS_HANDOFF_JSON=${lib.escapeShellArg (builtins.toJSON handoff)} \
          AOS_DEPLOYMENT_BUNDLE=${deploymentBundle} \
          out="$out" \
          "$CONFIG_SHELL" ${./_create-initrd-cpio.sh}
        '';
      }
    ];

    meta = {
      description = "AOS initrd (zstd-compressed cpio, systemd PID 1)";
    };
  };
  storeRoot = value: let
    path = builtins.toString value;
    matched = builtins.match "(/nix/store/[0-9a-z]{32}-[^/]+)(/.*)?" path;
  in
    if matched == null
    then throw "initrd retained dependency must be a path in the Nix store"
    # Substring preserves the input's Nix dependency context.
    else builtins.substring 0 (builtins.stringLength (builtins.head matched)) path;
  retainedRoots = lib.unique (map storeRoot (
    [initrdArchive registration deploymentBundle kernelModuleTree]
    ++ map (entry: entry.store_path) dependencyRoots
  ));
  initrdArtifact = mkDerivation {
    name = "aos-initrd";
    src = null;
    # The archive is data referenced by path. As a build dependency, a
    # cross build would require it to execute on the builder.
    buildDeps = [coreutils];
    allowedReferences = retainedRoots;
    dontStrip = true;
    dontNukeRefs = true;

    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out"
          ln -s ${initrdArchive}/initrd.img "$out/initrd.img"
          cp ${initrdArchive}/initrd-stage-contract.json "$out/initrd-stage-contract.json"
          ln -s ${deploymentBundle} "$out/deployment"

          # Every root is visible to Nix independently of archive compression.
          # Qualification checks exact direct references, including omissions.
          cat > "$out/reference-roots" <<'ROOTS'
          ${lib.concatStringsSep "\n" (map builtins.toString retainedRoots)}
          ROOTS
        '';
      }
    ];

    meta.description = "AOS initrd with explicit retained dependency roots";
    # Tests inspect the archive recipe, which is no build dependency here.
    passthru.archive = initrdArchive;
  };
in
  initrdArtifact
