##! System compatibility shim for AOS local sandboxes (`aos.sandbox.*`).
##!
##! All host policy, identities, kernel modules, sysctls, services, and
##! declarative sandbox reconciliation (`aos.abilities.sandbox.operations.ensure`)
##! live in the native package module `pkgs/tools/_aos-sandbox/module.nix`.
##!
##! This shim:
##! - installs `pkgs.aos-sandbox` (which pulls its native package module into
##!   host activation) and optional `pkgs.terrane`;
##! - builds tailored sandbox base root trees via `pkgs.mkSandboxBase` when a
##!   declarative sandbox specifies host-time `packages` or `modules`, and
##!   auto-registers them in `aos.sandbox.bases`;
##! - resolves `configFiles` + `configuration` into `configModules` (capped at
##!   64 KiB) for the native sandbox ability handler.
{
  config,
  lib,
  pkgs,
  packageModulesAvailable ? false,
  hostPackages ? [],
  ...
}: let
  cfg = config.aos.sandbox;
  sandboxModuleLoaded =
    packageModulesAvailable
    && builtins.any (p: (p.pname or p.name or "") == "aos-sandbox") hostPackages;

  enabledSandboxes = lib.filterAttrs (_: sbx: sbx.enable) cfg.sandboxes;

  # Build a tailored sandbox base root tree via `pkgs.mkSandboxBase` for any
  # declarative sandbox that requests host-time `packages` or `modules`.
  tailoredBaseDrvFor = name: sbx:
    if sbx.packages != [] || sbx.modules != []
    then
      pkgs.mkSandboxBase {
        name = "aos-sandbox-${name}";
        packages = sbx.packages;
        modules = sbx.modules;
      }
    else pkgs.aos-sandbox-base;

  tailoredBaseDrvs = lib.mapAttrs tailoredBaseDrvFor enabledSandboxes;
  baseDrvsWithContext = lib.unique ([pkgs.aos-sandbox-base] ++ builtins.attrValues tailoredBaseDrvs);
  tailoredBases = lib.mapAttrs (_: drv: builtins.unsafeDiscardStringContext "${drv}") tailoredBaseDrvs;

  sanitizeStem = raw: let
    base = builtins.baseNameOf (builtins.toString raw);
    stripped = lib.removeSuffix ".nix" base;
    chars = builtins.genList (i: builtins.substring i 1 stripped) (builtins.stringLength stripped);
    clean = lib.concatStrings (map (c:
      if builtins.match "[A-Za-z0-9._-]" c != null
      then c
      else "-")
    chars);
  in
    if clean == ""
    then "module"
    else builtins.substring 0 48 clean;

  pad2 = n:
    if n < 10
    then "0${toString n}"
    else toString n;

  resolvedConfigModulesFor = name: sbx: let
    fileMods =
      lib.imap (idx: file: {
        name = "00-host-${pad2 idx}-${sanitizeStem file}.nix";
        content = builtins.readFile file;
      })
      sbx.configFiles;
    inlineMod = lib.optional (sbx.configuration != null) {
      name = "00-host-${pad2 (builtins.length sbx.configFiles)}-${sanitizeStem name}.nix";
      content = sbx.configuration;
    };
  in
    fileMods ++ inlineMod;

  discard = value: builtins.unsafeDiscardStringContext (builtins.toString value);

  retainedSandboxSpec = name: sbx: {
    inherit
      (sbx)
      enable
      autoStart
      requireStatePool
      memory
      cpu
      tasks
      disk
      dns
      fuse
      kvm
      allow
      hostAllowlist
      proxyOnly
      publish
      workdir
      env
      secretFiles
      ;
    base =
      if sbx.base != ""
      then discard sbx.base
      else "";
    roots = map discard sbx.roots;
    configModules =
      if sbx.configModules != []
      then sbx.configModules
      else resolvedConfigModulesFor name sbx;
  };

  retainedHostPolicyData = {
    enable = true;
    inherit
      (cfg)
      usersGroup
      usersGid
      adminsGroup
      adminsGid
      uidBase
      projectBase
      subnet
      capacity
      pool
      maxPerUser
      rootExemptFromMaxPerUser
      allowKvm
      maxDisk
      maxMemory
      maxCpu
      maxTasks
      hostRegistry
      attachRoots
      secretRoots
      socketRoots
      destinations
      internet
      publishLow
      publishHigh
      sliceMemoryMax
      sliceCpuQuota
      dnsUseHostResolv
      dnsmasqExtraArgs
      ;
    bases = map discard cfg.bases;
    terrane = {
      inherit (cfg.terrane) enable storeLocation ipcDir domains issuers;
    };
    buildBroker = {
      inherit
        (cfg.buildBroker)
        enable
        socketPath
        reapiSocketPath
        reapiListenSocketPath
        walDir
        networkPolicyPath
        domain
        retireHostNixDaemon
        closureManifest
        parentStoreStage
        workerMemoryBytes
        workerDiskBytes
        workerCpuPercent
        workerTasks
        maxActiveBuilds
        maxPromoteBytes
        maxAddToStoreBytes
        substituterUrls
        allowOnDemandSubstitute
        readOnlyUpstream
        nixUploadUrl
        trustedPublicKeys
        socketGroup
        socketMode
        ;
    };
    netProxy = {
      inherit
        (cfg.netProxy)
        enable
        mode
        listenPort
        connectAllowed
        requireSniMatch
        allowHttp
        allowIpv6
        allowTaintedExplicitCidr
        allowFodNetwork
        mirrors
        cacheMaxBytes
        maxFetchBytes
        maxRedirects
        deniedCidrs
        deniedHostSuffixes
        extraCaBundle
        terraneReapiSocket
        memoryMaxBytes
        openFiles
        user
        uid
        group
        gid
        ;
    };
    sandboxes = lib.mapAttrs retainedSandboxSpec enabledSandboxes;
    _resolvedSandboxBases = tailoredBases;
    _resolvedSandboxConfigModules = lib.mapAttrs resolvedConfigModulesFor enabledSandboxes;
  };

  retainedHostPolicyJsonLiteral =
    builtins.replaceStrings ["\${"] ["\\\${"] (builtins.toJSON (builtins.toJSON retainedHostPolicyData));

  # Materialize with `builtins.toFile` so host-stage evaluation can import this
  # module without triggering IFD under `--option allow-import-from-derivation false`.
  sandboxHostPolicy = builtins.toFile "aos-sandbox-host-policy.nix" ''
    {...}: {
      aos.sandbox = builtins.fromJSON ${retainedHostPolicyJsonLiteral};
    }
  '';
in {
  imports = lib.optionals (!sandboxModuleLoaded) [../../pkgs/tools/_aos-sandbox/options.nix];

  config = lib.mkIf cfg.enable {
    aos.activation.stages.host.configuration = [sandboxHostPolicy];
    aos.activation.stages.host.supplementalInputs = map (drv: "${drv}") baseDrvsWithContext;

    environment.systemPackages =
      [
        pkgs.aos-sandbox
        pkgs.conntrack-tools
        pkgs.dnsmasq
        pkgs.iproute2
        pkgs.kmod
        pkgs.nftables
        pkgs.xfsprogs
      ]
      ++ lib.optional cfg.terrane.enable pkgs.terrane;

    # Keep configured sandbox base root trees in the host toplevel closure while
    # passing context-free store paths into the native effect graph.
    environment.etc."aos/sandbox/base-closures".text =
      lib.concatStringsSep "\n" (map (drv: "${drv}") baseDrvsWithContext) + "\n";

    aos.sandbox.bases = lib.mkDefault (
      lib.unique ([(builtins.unsafeDiscardStringContext "${pkgs.aos-sandbox-base}")] ++ builtins.attrValues tailoredBases)
    );

    aos.sandbox._resolvedSandboxBases = tailoredBases;
    aos.sandbox._resolvedSandboxConfigModules = lib.mapAttrs resolvedConfigModulesFor enabledSandboxes;
  };
}
