##! Terrane content-addressed tree store daemon suite composition.
##!
##! Disabled by default. When enabled, provisions six distinct system accounts
##! matching `Terrane.Programs` (`terraned`, `terrane-gc`, `terrane-cache`,
##! `terrane-seal`, `terrane-fuse`, `terrane-compact`), renders
##! `/etc/terrane/config.toml`, and wires privilege-separated systemd services
##! including root pre-start quota and directory setup (`terrane-cached
##! --setup-root`), `BindsTo=` / `PartOf=` coupling between `terrane-cached`
##! and `terrane-seal`, and the non-deleting L0 WAL to L1 catalog compactor
##! (`terrane-compact.service`).
{
  config,
  lib,
  options,
  pkgs,
  ...
}: let
  cfg = config.aos.terrane;

  isCleanAbsolutePath = path:
    lib.hasPrefix "/" path
    && builtins.match "/([^/]+(/[^/]+)*)?" path != null
    && !(lib.hasInfix "/./" path)
    && !(lib.hasInfix "/../" path)
    && !(lib.hasSuffix "/." path)
    && !(lib.hasSuffix "/.." path);

  isNonRootCleanAbsolutePath = path:
    isCleanAbsolutePath path && path != "/";

  isLowerHex32 = value: builtins.match "[0-9a-f]{32}" value != null;
  isLowerHex64 = value: builtins.match "[0-9a-f]{64}" value != null;

  isValidFreshness = value:
    value == "monotonic" || builtins.match "strict:[1-9][0-9]*" value != null;

  isValidDomain = domain:
    domain
    == "public"
    || (
      builtins.stringLength domain
      >= 1
      && builtins.stringLength domain <= 63
      && builtins.match "[a-z0-9.-]+" domain != null
      && domain != "."
      && domain != ".."
    );

  isMountedSurface = surface: surface == "mount" || surface == "image";

  isExpiringSurface = surface:
    surface == "nix" || surface == "reapi" || surface == "oci" || surface == "actions";

  isCleanPrefix = prefix:
    prefix
    == ""
    || (
      let
        parts = lib.splitString "/" prefix;
      in
        builtins.all (part: part != "" && part != "." && part != "..") parts
    );

  isValidBucketRest = rest: let
    parts = lib.splitString "/" rest;
    bucket = builtins.head parts;
    prefix = lib.concatStringsSep "/" (builtins.tail parts);
  in
    bucket
    != ""
    && bucket != "."
    && bucket != ".."
    && builtins.match "[a-z0-9.-]+" bucket != null
    && isCleanPrefix prefix;

  isValidGatewayRest = rest: let
    host = lib.removeSuffix "/" rest;
  in
    host != "" && builtins.match "[a-z0-9.:-]+" host != null;

  isCommitView = view:
    builtins.match "blake3:[0-9a-f]{64}(:.+)?" view != null;

  isValidExposureView = view:
    view
    != ""
    && !(lib.hasSuffix ":" view)
    && (
      isCommitView view
      || lib.hasPrefix "heads/" view
      || lib.hasPrefix "tags/" view
      || lib.hasPrefix "jobs/" view
    );

  locationMatchesKind = kind: location: let
    filePath = lib.removePrefix "file://" location;
  in
    if kind == "directory" || kind == "shared"
    then lib.hasPrefix "file:///" location && filePath != "/" && isCleanAbsolutePath filePath
    else if kind == "bucket"
    then
      (lib.hasPrefix "s3://" location && isValidBucketRest (lib.removePrefix "s3://" location))
      || (lib.hasPrefix "gs://" location && isValidBucketRest (lib.removePrefix "gs://" location))
    else
      lib.hasPrefix "https://" location
      && isValidGatewayRest (lib.removePrefix "https://" location);

  localStorePath = lib.removePrefix "file://" cfg.storeLocation;

  s3Rest = lib.removePrefix "s3://" cfg.storeLocation;
  s3Parts = lib.splitString "/" s3Rest;
  s3Bucket = builtins.head s3Parts;
  s3Prefix = lib.concatStringsSep "/" (builtins.tail s3Parts);

  gsRest = lib.removePrefix "gs://" cfg.storeLocation;
  gsParts = lib.splitString "/" gsRest;
  gsBucket = builtins.head gsParts;
  gsPrefix = lib.concatStringsSep "/" (builtins.tail gsParts);

  localExtraTierPaths = map (tier: lib.removePrefix "file://" tier.location) (
    builtins.filter (
      tier:
        (tier.kind == "directory" || tier.kind == "shared")
        && lib.hasPrefix "file:///" tier.location
    )
    cfg.extraTiers
  );

  extraTierArgs =
    lib.concatMapStrings (
      path: " \\\n  --tier ${lib.escapeShellArg path}"
    )
    localExtraTierPaths;

  storeLocationMatchesKind = locationMatchesKind cfg.storeKind cfg.storeLocation;

  tlsPaired = (cfg.gateway.tlsCert == null) == (cfg.gateway.tlsKey == null);

  renderStringArray = items:
    "["
    + lib.concatStringsSep ", " (map builtins.toJSON items)
    + "]";

  issuersToml = renderStringArray cfg.issuers;

  renderTier = home: tier: ''
    [[tiers]]
    kind = ${builtins.toJSON tier.kind}
    location = ${builtins.toJSON tier.location}
    home = ${
      if home
      then "true"
      else "false"
    }
  '';

  # `Terrane.Config.tierProblems` requires tiers in read order ending with the
  # single `home = true` tier, so read-through `extraTiers` always precede it.
  tiersBlocks = lib.concatStringsSep "\n" (
    map (renderTier false) cfg.extraTiers
    ++ [
      (renderTier true {
        kind = cfg.storeKind;
        location = cfg.storeLocation;
      })
    ]
  );

  renderExposure = exp: ''
    [[exposures]]
    view = ${builtins.toJSON exp.view}
    domain = ${builtins.toJSON exp.domain}
    surface = ${builtins.toJSON exp.surface}
    endpoint = ${builtins.toJSON exp.endpoint}
    reader = ${builtins.toJSON exp.reader}
    ${lib.optionalString (exp.writer != null) "writer = ${builtins.toJSON exp.writer}\n"}tokenFile = ${builtins.toJSON exp.tokenFile}
    ${lib.optionalString (exp.retention != null) "retention = ${toString exp.retention}\n"}${lib.optionalString (exp.selector != null) "selector = ${builtins.toJSON exp.selector}\n"}${lib.optionalString (exp.freshness != null) "freshness = ${builtins.toJSON exp.freshness}\n"}${lib.optionalString (exp.quotaBytes != null) "quotaBytes = ${toString exp.quotaBytes}\n"}'';

  exposuresBlocks = lib.optionalString (cfg.exposures != []) (
    "\n" + lib.concatStringsSep "\n" (map renderExposure cfg.exposures)
  );

  tlsLines = lib.optionalString (cfg.gateway.tlsCert != null) ''
    tlsCert = ${builtins.toJSON cfg.gateway.tlsCert}
    tlsKey = ${builtins.toJSON cfg.gateway.tlsKey}
  '';

  timingBlock = ''

    [timing]
    writerTtl = ${toString cfg.timing.writerTtl}
    readerTtl = ${toString cfg.timing.readerTtl}
    listLag = ${toString cfg.timing.listLag}
    grace = ${toString cfg.timing.grace}
    variantTtl = ${toString cfg.timing.variantTtl}
  '';

  cacheBlock = lib.optionalString cfg.cache.enable ''

    [cache]
    directory = ${builtins.toJSON cfg.cache.directory}
    limit = ${toString cfg.cache.limit}
    grace = ${toString cfg.cache.grace}
  '';

  gatewayBlock = lib.optionalString cfg.gateway.enable ''

    [gateway]
    address = ${builtins.toJSON cfg.gateway.address}
    ${tlsLines}maxPack = ${toString cfg.gateway.maxPack}
    maxScanLimit = ${toString cfg.gateway.maxScanLimit}
    ${lib.optionalString (cfg.gateway.defaultSelector != null) "defaultSelector = ${builtins.toJSON cfg.gateway.defaultSelector}\n"}${lib.optionalString (cfg.gateway.accessTouchTokenFile != null) "accessTouchTokenFile = ${builtins.toJSON cfg.gateway.accessTouchTokenFile}\n"}'';

  renderQuorumRule = rule: ''
    [[catalog.quorumRules]]
    labelKey = ${builtins.toJSON rule.labelKey}
    labelValue = ${builtins.toJSON rule.labelValue}
    authorizedEndorsers = ${renderStringArray rule.authorizedEndorsers}
    threshold = ${toString rule.threshold}
  '';

  renderCatalogRoute = route: ''
    [[catalog.routes]]
    prefix = ${builtins.toJSON route.prefix}
    cred = ${builtins.toJSON route.cred}
    bucket = ${builtins.toJSON route.bucket}
    mode = ${builtins.toJSON route.mode}
  '';

  catalogBlock = lib.optionalString cfg.catalog.enable (''

      [catalog]
      catalogId = ${builtins.toJSON cfg.catalog.catalogId}
      snapshotKeys = ${renderStringArray cfg.catalog.snapshotKeys}
      tsKeys = ${renderStringArray cfg.catalog.tsKeys}
      compactLeaseTerm = ${toString cfg.catalog.compactLeaseTerm}
      compactLeaseMargin = ${toString cfg.catalog.compactLeaseMargin}
      ${lib.optionalString (cfg.catalog.minFreshness != null) "minFreshness = ${toString cfg.catalog.minFreshness}\n"}''
    + lib.optionalString (cfg.catalog.quorumRules != []) (
      "\n" + lib.concatStringsSep "\n" (map renderQuorumRule cfg.catalog.quorumRules)
    )
    + lib.optionalString (cfg.catalog.routes != []) (
      "\n" + lib.concatStringsSep "\n" (map renderCatalogRoute cfg.catalog.routes)
    ));

  effectiveGcSweepSeconds =
    if cfg.collector.intervalSecs != null
    then cfg.collector.intervalSecs
    else cfg.gc.sweepSeconds;

  compactorBlock = lib.optionalString cfg.compactor.enable ''

    [compactor]
    holder = ${builtins.toJSON cfg.compactor.holder}
    snapshotKeyFile = ${builtins.toJSON cfg.compactor.snapshotKeyFile}
    tsKeyFile = ${builtins.toJSON cfg.compactor.tsKeyFile}
    pollSeconds = ${toString cfg.compactor.pollSeconds}
    timestampTtl = ${toString cfg.compactor.timestampTtl}
    bloomBits = ${toString cfg.compactor.bloomBits}
    trustedTouchWriters = ${renderStringArray cfg.compactor.trustedTouchWriters}
  '';

  gcBlock = lib.optionalString cfg.collector.enable ''

    [gc]
    holder = ${builtins.toJSON cfg.gc.holder}
    leaseTerm = ${toString cfg.gc.leaseTerm}
    leaseMargin = ${toString cfg.gc.leaseMargin}
    sweepSeconds = ${toString effectiveGcSweepSeconds}
  '';

  renderedConfig = ''
    issuers = ${issuersToml}
    ipcDir = ${builtins.toJSON cfg.ipcDir}

    ${tiersBlocks}${exposuresBlocks}${timingBlock}${cacheBlock}${gatewayBlock}${catalogBlock}${compactorBlock}${gcBlock}
  '';

  environmentFileConfig = lib.optionalAttrs (cfg.environmentFile != null) {
    EnvironmentFile = cfg.environmentFile;
  };

  # Hardening baseline for the privileged `terrane-cache-setup` pre-start unit,
  # which must retain root capabilities, block-device visibility for `quotactl`,
  # and SGID bit creation (`02700`/`02750`/`3770`).
  setupHardening = {
    NoNewPrivileges = "yes";
    ProtectSystem = "strict";
    ProtectHome = "yes";
    PrivateTmp = "yes";
    LockPersonality = "yes";
    MemoryDenyWriteExecute = "yes";
    ProtectKernelTunables = "yes";
    ProtectKernelModules = "yes";
    ProtectControlGroups = "yes";
    ProtectKernelLogs = "yes";
    ProtectClock = "yes";
    ProtectHostname = "yes";
    RestrictNamespaces = "yes";
    RestrictRealtime = "yes";
    SystemCallArchitectures = "native";
  };

  # Tightened hardening shared by the unprivileged long-running daemons
  # (`terraned`, `terrane-gc`, `terrane-compact`, `terrane-seal`,
  # `terrane-cached`).
  # Omit `RestrictSUIDSGID = "yes"`: `sealed/` (`02750`), `staging/` (`02700`),
  # and shared directory stores (`02770`) intentionally inherit `S_ISGID` onto
  # child subdirectories for cross-UID group sharing, which `RestrictSUIDSGID`
  # blocks with `EPERM` on `mkdirat`.
  commonHardening =
    setupHardening
    // {
      CapabilityBoundingSet = "";
      PrivateDevices = "yes";
    };

  runtimeDirConfig = lib.optionalAttrs (cfg.ipcDir == "/run/terrane") {
    RuntimeDirectory = "terrane";
    RuntimeDirectoryMode = "3770";
    RuntimeDirectoryPreserve = "yes";
  };

  setupRootCommand =
    "+${pkgs.terrane}/bin/terrane-cached --setup-root"
    + " --root ${lib.escapeShellArg cfg.cache.directory}"
    + " --project-id ${toString cfg.cache.projectId}"
    + " --limit-bytes ${toString cfg.cache.limit}"
    + " --seal-uid 423"
    + " --cache-uid 422"
    + " --cache-gid 422";

  setupIpcDirCommand = "+${pkgs.coreutils}/bin/install -d -m 3770 -o 422 -g 422 ${lib.escapeShellArg cfg.ipcDir}";

  collectorArgs =
    if cfg.storeKind == "directory"
    then "--fs-root ${lib.escapeShellArg localStorePath}"
    else if lib.hasPrefix "gs://" cfg.storeLocation
    then
      "--gs-bucket ${lib.escapeShellArg gsBucket}"
      + lib.optionalString (gsPrefix != "") " --gs-prefix ${lib.escapeShellArg gsPrefix}"
    else
      "--s3-bucket ${lib.escapeShellArg s3Bucket}"
      + lib.optionalString (s3Prefix != "") " --s3-prefix ${lib.escapeShellArg s3Prefix}";

  sysusersLines =
    [
      "g terraned 420"
      "g terrane-gc 421"
      "g terrane-cache 422"
      "g terrane-seal 423"
      "g terrane-fuse 424"
      "g terrane-compact 425"
      "g terrane-reapi 426"
      ''u terraned 420:420 "Terrane HTTP gateway daemon" / /sbin/nologin''
      ''u terrane-gc 421:421 "Terrane garbage collector daemon" / /sbin/nologin''
      ''u terrane-cache 422:422 "Terrane host cache daemon" / /sbin/nologin''
      ''u terrane-seal 423:423 "Terrane fs-verity sealer daemon" / /sbin/nologin''
      ''u terrane-fuse 424:424 "Terrane read-only FUSE server" / /sbin/nologin''
      ''u terrane-compact 425:425 "Terrane L0 WAL to L1 catalog compactor" / /sbin/nologin''
      "m terraned terrane-reapi"
      "m terrane-seal terrane-cache"
      "m terrane-fuse terrane-cache"
    ]
    ++ lib.optionals (cfg.storeKind == "directory") [
      "m terrane-gc terraned"
      "m terrane-cache terraned"
      "m terrane-compact terraned"
    ];

  reapiDomainTokenArgs = lib.concatMapStrings (
    domain: " --reapi-domain-token ${lib.escapeShellArg "${domain}=${cfg.gateway.reapiDomainTokens.${domain}}"}"
  ) (builtins.attrNames cfg.gateway.reapiDomainTokens);

  reapiUnixArgs =
    lib.optionalString (cfg.gateway.reapiUnixSocket != null) (
      " --reapi-unix-socket ${lib.escapeShellArg cfg.gateway.reapiUnixSocket}"
      + " --reapi-unix-mode ${lib.escapeShellArg cfg.gateway.reapiUnixMode}"
      + lib.concatMapStrings (uid: " --reapi-unix-allowed-uid ${toString uid}") cfg.gateway.reapiUnixAllowedUids
      + lib.concatMapStrings (gid: " --reapi-unix-allowed-gid ${toString gid}") cfg.gateway.reapiUnixAllowedGids
    )
    + reapiDomainTokenArgs;

  domainCacheNames = builtins.attrNames cfg.cache.domains;

  isValidDomainCacheSlug = slug:
    builtins.stringLength slug
    >= 1
    && builtins.stringLength slug <= 63
    && builtins.match "[a-z0-9-]+" slug != null;

  isValidCacheDomainName = domain:
    domain
    == "public"
    || (
      lib.hasPrefix "private/" domain
      && isValidDomain (lib.removePrefix "private/" domain)
      && (lib.removePrefix "private/" domain) != "public"
    );

  domainCacheProjectIds =
    lib.optionals cfg.cache.enable [cfg.cache.projectId]
    ++ map (slug: cfg.cache.domains.${slug}.projectId) domainCacheNames;

  domainCacheAllTiers =
    lib.concatMap (slug: cfg.cache.domains.${slug}.extraTiers) domainCacheNames;

  mkDomainCacheServices = slug: domCfg: let
    domRoot = "${cfg.cache.directory}/domains/${slug}";
    domIpc = "${cfg.ipcDir}/domains/${slug}";
    domTierArgs =
      lib.concatMapStrings (
        path: " \\\n  --tier ${lib.escapeShellArg path}"
      )
      domCfg.extraTiers;
    setupCmd =
      "+${pkgs.terrane}/bin/terrane-cached --setup-root"
      + " --root ${lib.escapeShellArg domRoot}"
      + " --project-id ${toString domCfg.projectId}"
      + " --limit-bytes ${toString domCfg.limit}"
      + " --seal-uid 423"
      + " --cache-uid 422"
      + " --cache-gid 422";
    setupDomIpcCmd = "+${pkgs.coreutils}/bin/install -d -m 3770 -o 422 -g 422 ${lib.escapeShellArg domIpc}";
    setupUnit = "terrane-cache-setup-${slug}";
    sealUnit = "terrane-seal-${slug}";
    cacheUnit = "terrane-cached-${slug}";
  in {
    ${setupUnit} = {
      description = "Terrane domain cache (${domCfg.domain}) quota and layout initialization";
      wantedBy = ["multi-user.target"];
      after = ["local-fs.target" "systemd-tmpfiles-setup.service" "terrane-accounts.service"];
      requires = ["terrane-accounts.service"];
      before = ["${sealUnit}.service" "${cacheUnit}.service"];
      serviceConfig =
        setupHardening
        // {
          Type = "oneshot";
          RemainAfterExit = "yes";
          RestrictAddressFamilies = ["AF_UNIX"];
          ReadWritePaths = [
            "-${domRoot}"
            "-${domIpc}"
          ];
          ExecStartPre = [setupDomIpcCmd];
          ExecStart = setupCmd;
        };
    };

    ${sealUnit} = {
      description = "Terrane network-less fs-verity sealer (${domCfg.domain})";
      wantedBy = ["multi-user.target"];
      after = ["local-fs.target" "terrane-accounts.service" "${setupUnit}.service"];
      requires = ["terrane-accounts.service" "${setupUnit}.service"];
      partOf = ["${cacheUnit}.service"];
      serviceConfig =
        commonHardening
        // {
          Type = "simple";
          User = "terrane-seal";
          Group = "terrane-seal";
          SupplementaryGroups = ["terrane-cache"];
          PrivateNetwork = "yes";
          RestrictAddressFamilies = ["AF_UNIX"];
          ReadWritePaths = [
            domRoot
            domIpc
          ];
          Restart = "on-failure";
          RestartSec = 2;
        };
      script = ''
        exec ${pkgs.terrane}/bin/terrane-seal \
          --socket ${lib.escapeShellArg "${domIpc}/seal.sock"} \
          --root ${lib.escapeShellArg domRoot} \
          --cache-uid 422
      '';
    };

    ${cacheUnit} = {
      description = "Terrane host content cache daemon (${domCfg.domain})";
      wantedBy = ["multi-user.target"];
      after = ["local-fs.target" "terrane-accounts.service" "${setupUnit}.service" "${sealUnit}.service"];
      requires = ["terrane-accounts.service" "${setupUnit}.service"];
      bindsTo = ["${sealUnit}.service"];
      partOf = ["${sealUnit}.service"];
      serviceConfig =
        commonHardening
        // environmentFileConfig
        // {
          Type = "simple";
          User = "terrane-cache";
          Group = "terrane-cache";
          UMask = "0007";
          RestrictAddressFamilies = ["AF_UNIX" "AF_INET" "AF_INET6"];
          ReadWritePaths =
            [
              domRoot
              domIpc
            ]
            ++ lib.optionals (cfg.storeKind == "directory") [localStorePath];
          Restart = "on-failure";
          RestartSec = 2;
        }
        // lib.optionalAttrs (domCfg.extraTiers != []) {
          ReadOnlyPaths = domCfg.extraTiers;
        }
        // lib.optionalAttrs (cfg.storeKind == "directory") {
          SupplementaryGroups = ["terraned"];
        };
      script = ''
        exec ${pkgs.terrane}/bin/terrane-cached \
          --socket ${lib.escapeShellArg "${domIpc}/cache.sock"} \
          --sealer-socket ${lib.escapeShellArg "${domIpc}/seal.sock"} \
          --root ${lib.escapeShellArg domRoot} \
          --domain ${lib.escapeShellArg domCfg.domain} \
          --limit-bytes ${toString domCfg.limit} \
          --grace-secs ${toString domCfg.grace} \
          --store ${lib.escapeShellArg cfg.storeLocation} \
          --sealer-uid 423 \
          --reader-uid 424${lib.optionalString ((options.aos ? sandbox) && config.aos.sandbox.enable) " \\\n          --reader-uid 0"}${domTierArgs}
      '';
    };
  };

  tmpfilesLines =
    [
      "d ${cfg.ipcDir} 3770 terrane-cache terrane-cache - -"
    ]
    ++ lib.optionals (domainCacheNames != []) [
      "d ${cfg.ipcDir}/domains 3770 terrane-cache terrane-cache - -"
      "d ${cfg.cache.directory}/domains 0750 terrane-cache terrane-cache - -"
    ]
    ++ lib.concatMap (slug: [
      "d ${cfg.ipcDir}/domains/${slug} 3770 terrane-cache terrane-cache - -"
      "d ${cfg.cache.directory}/domains/${slug} 0750 terrane-cache terrane-cache - -"
    ])
    domainCacheNames
    ++ lib.optionals (cfg.storeKind == "directory") [
      "d ${localStorePath} 2770 terraned terraned - -"
    ]
    ++ lib.optionals (cfg.gateway.reapiUnixSocket != null && builtins.dirOf cfg.gateway.reapiUnixSocket != "/run") (
      let
        reapiDir = builtins.dirOf cfg.gateway.reapiUnixSocket;
        reapiParent = builtins.dirOf reapiDir;
      in
        lib.optional (reapiParent != "/run" && reapiParent != "/") "d ${reapiParent} 0755 terraned terraned - -"
        # Setgid (`2750`) ensures the bound Unix socket inherits `reapiUnixGroup`
        # while blocking all world traversal.
        ++ ["d ${reapiDir} 2750 terraned ${cfg.gateway.reapiUnixGroup} - -"]
    )
    ++ lib.optionals cfg.cache.enable [
      # Keep the domain cache root empty until `terrane-cache-setup.service`
      # runs `terrane-cached --setup-root`, which requires an empty root on
      # first project-quota binding before creating subdirectories with
      # inherited `project_id` and `FS_XFLAG_PROJINHERIT`.
      "d ${cfg.cache.directory} 0750 terrane-cache terrane-cache - -"
    ]
    ++ lib.optionals (cfg.fuseMount.enable && cfg.fuseMount.mountpoint != null) [
      "d ${cfg.fuseMount.mountpoint} 0755 terrane-fuse terrane-fuse - -"
    ];
in {
  options.aos.terrane = {
    enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable the Terrane content-addressed tree store daemon suite.";
    };

    storeKind = lib.mkOption {
      type = lib.types.enum ["directory" "bucket" "gateway"];
      default = "directory";
      description = "Home tier store kind written into `/etc/terrane/config.toml`.";
    };

    storeLocation = lib.mkOption {
      type = lib.types.str;
      default = "file:///var/lib/terrane/store";
      description = "Home tier store URL matching `storeKind` (`file:///...`, `s3://...`/`gs://...`, or `https://...`).";
    };

    issuers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = "Unique 64-character lowercase hexadecimal 32-byte Ed25519 issuer public keys.";
    };

    ipcDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/terrane";
      description = "Clean absolute directory for Unix-domain sockets shared by host daemons.";
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional clean absolute path to a systemd EnvironmentFile (for example S3/R2/GCS credentials) passed to `terraned`, `terrane-gc`, `terrane-compact`, and `terrane-cached`.";
    };

    extraTiers = lib.mkOption {
      type = lib.types.listOf (lib.types.submodule {
        options = {
          kind = lib.mkOption {
            type = lib.types.enum ["directory" "shared" "bucket" "gateway"];
            description = "Read-through tier store kind (`Terrane.Config.StoreKind`).";
          };

          location = lib.mkOption {
            type = lib.types.str;
            description = "Read-through tier store URL matching `kind` (`file:///...`, `s3://...`/`gs://...`, or `https://...`).";
          };
        };
      });
      default = [];
      description = "Additional read-through `[[tiers]]` (`home = false`) ordered ahead of the `home = true` tier in `/etc/terrane/config.toml`.";
    };

    exposures = lib.mkOption {
      type = lib.types.listOf (lib.types.submodule {
        options = {
          surface = lib.mkOption {
            type = lib.types.enum ["mount" "image" "nix" "reapi" "oci" "actions"];
            description = "Exposure interface kind (`Terrane.Config.SurfaceKind`).";
          };

          view = lib.mkOption {
            type = lib.types.str;
            description = "View target (`REF[:SUBDIR]` or `COMMIT[:SUBDIR]`).";
          };

          domain = lib.mkOption {
            type = lib.types.str;
            default = "public";
            description = "Disclosure domain served by this exposure (`public` or a private domain name).";
          };

          endpoint = lib.mkOption {
            type = lib.types.str;
            description = "Clean absolute mount point for `mount`/`image`, or listening address/endpoint for protocol surfaces.";
          };

          reader = lib.mkOption {
            type = lib.types.enum ["pinned" "following"];
            default = "following";
            description = "Whether readers see one pinned commit or follow a moving ref (`Terrane.Surface.ReaderMode`).";
          };

          writer = lib.mkOption {
            type = lib.types.nullOr (lib.types.enum ["manual" "onFsync"]);
            default = null;
            description = "Writer publication mode (`manual` or `onFsync`), or `null` for a read-only exposure.";
          };

          tokenFile = lib.mkOption {
            type = lib.types.str;
            description = "Clean absolute path to the mode-`0600` token+holder-key bundle file.";
          };

          retention = lib.mkOption {
            type = lib.types.nullOr lib.types.int;
            default = null;
            description = "Optional positive retention age in seconds (valid only for expiring cache surfaces `nix`, `reapi`, `oci`, and `actions`).";
          };

          selector = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            description = "Optional structured provenance selector specification for unified catalog routing.";
          };

          freshness = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            description = "Optional snapshot freshness mode (`monotonic` or `strict:<seconds>`).";
          };

          quotaBytes = lib.mkOption {
            type = lib.types.nullOr lib.types.int;
            default = null;
            description = "Optional positive byte quota enforced during compaction retention (valid only for expiring cache surfaces `nix`, `reapi`, `oci`, and `actions`).";
          };
        };
      });
      default = [];
      description = "Protocol and mount `[[exposures]]` rendered into `/etc/terrane/config.toml` matching `Terrane.Config.Exposure`.";
    };

    timing = {
      writerTtl = lib.mkOption {
        type = lib.types.int;
        default = 3600;
        description = "Maximum active WAL writer session TTL in seconds (`Terrane.Collect.Catalog.CatalogTiming.writerTtl`).";
      };

      readerTtl = lib.mkOption {
        type = lib.types.int;
        default = 3600;
        description = "Maximum reader manifest/hotcache snapshot TTL in seconds (`Terrane.Collect.Catalog.CatalogTiming.readerTtl`).";
      };

      listLag = lib.mkOption {
        type = lib.types.int;
        default = 3600;
        description = "Upper bound on object-store listing visibility lag in seconds.";
      };

      grace = lib.mkOption {
        type = lib.types.int;
        default = 86400;
        description = "Minimum grace period in seconds before unreachable packs or metadata may be tombstoned (must satisfy `writerTtl + 2 * listLag < grace` and `readerTtl + 2 * listLag < grace`).";
      };

      variantTtl = lib.mkOption {
        type = lib.types.int;
        default = 2592000;
        description = "Maximum retention window in seconds for superseded variants and tombstones.";
      };
    };

    gateway = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable the `terraned` HTTP gateway service when `aos.terrane.enable` is true.";
      };

      address = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.1:8443";
        description = "Listening address for `terraned`.";
      };

      tlsCert = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional clean absolute path to the gateway TLS certificate.";
      };

      tlsKey = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional clean absolute path to the gateway TLS private key.";
      };

      maxPack = lib.mkOption {
        type = lib.types.int;
        default = 134217728;
        description = "Maximum accepted pack upload size in bytes.";
      };

      defaultSelector = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional default provenance selector specification applied when requests omit `Terrane-Selector`.";
      };

      maxScanLimit = lib.mkOption {
        type = lib.types.int;
        default = 1000;
        description = "Maximum number of catalog entries returned per `catalogScan` page.";
      };

      accessTouchTokenFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional clean non-root absolute path to a token bundle used to emit authenticated `ns = \"access\"` LRU touch entries.";
      };

      reapiUnixSocket = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional clean absolute Unix-domain socket path in a dedicated subdirectory (e.g. `/run/terraned/reapi/reapi.sock`) where `terraned` exposes HTTP/2 gRPC REAPI v2 with Bazel `:authority` normalization.";
      };

      reapiUnixMode = lib.mkOption {
        type = lib.types.str;
        default = "0660";
        description = "Octal permission mode applied to `reapiUnixSocket` (world permission bits are forbidden; defaults to `0660`).";
      };

      reapiUnixGroup = lib.mkOption {
        type = lib.types.str;
        default = "terrane-reapi";
        description = "Host group owning the dedicated `reapiUnixSocket` parent directory (`2750`) and socket (defaults to `terrane-reapi`, GID 426).";
      };

      reapiUnixAllowedUids = lib.mkOption {
        type = lib.types.listOf lib.types.int;
        default =
          [0]
          ++ lib.optional (
            (options.aos ? sandbox)
            && config.aos.sandbox.enable
            && config.aos.sandbox.netProxy.enable
            && config.aos.sandbox.netProxy.terraneReapiSocket != null
          )
          config.aos.sandbox.netProxy.uid;
        defaultText = lib.literalExpression "[0] (plus `aos.sandbox.netProxy.uid` when `aos-net-proxy` targets the Terrane REAPI socket)";
        description = "Host UIDs authorized via `SO_PEERCRED` to connect to `reapiUnixSocket`.";
      };

      reapiUnixAllowedGids = lib.mkOption {
        type = lib.types.listOf lib.types.int;
        default = [];
        description = "Optional host GIDs authorized via `SO_PEERCRED` to connect to `reapiUnixSocket`.";
      };

      reapiDomainTokens = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = {};
        example = {
          "private/team-a" = "/etc/terrane/reapi-team-a.token";
        };
        description = "Optional per-domain REAPI `TokenBundle` file paths passed to `terraned` via `--reapi-domain-token <domain>=<path>` for durable multi-domain REAPI WAL persistence.";
      };
    };

    catalog = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Render `[catalog]` verification keys, compaction lease policy, quorum rules, and store routes into `/etc/terrane/config.toml`.";
      };

      catalogId = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "32-character lowercase hexadecimal 16-byte catalog UUID (`STORE.catalog_id`).";
      };

      snapshotKeys = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Non-empty list of unique 64-character lowercase hexadecimal Ed25519 Snapshot authority public keys.";
      };

      tsKeys = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Non-empty list of unique 64-character lowercase hexadecimal Ed25519 Timestamp authority public keys.";
      };

      compactLeaseTerm = lib.mkOption {
        type = lib.types.int;
        default = 300;
        description = "Per-domain compaction lease term in seconds (`0 < compactLeaseMargin < compactLeaseTerm`).";
      };

      compactLeaseMargin = lib.mkOption {
        type = lib.types.int;
        default = 30;
        description = "Per-domain compaction lease `CLOCK_BOOTTIME` safety margin in seconds (`0 < compactLeaseMargin < compactLeaseTerm`).";
      };

      minFreshness = lib.mkOption {
        type = lib.types.nullOr lib.types.int;
        default = null;
        description = "Optional minimum positive strict snapshot freshness ceiling in seconds (`Terrane.Config.CatalogConfig.minFreshness`).";
      };

      quorumRules = lib.mkOption {
        type = lib.types.listOf (lib.types.submodule {
          options = {
            labelKey = lib.mkOption {
              type = lib.types.str;
              description = "Endorsement label key.";
            };
            labelValue = lib.mkOption {
              type = lib.types.str;
              description = "Endorsement label value.";
            };
            authorizedEndorsers = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              description = "Unique 64-character lowercase hexadecimal Ed25519 endorser public keys.";
            };
            threshold = lib.mkOption {
              type = lib.types.int;
              description = "Minimum distinct endorser signatures required (`1 <= threshold <= len(authorizedEndorsers)`).";
            };
          };
        });
        default = [];
        description = "Quorum endorsement rules (`[[catalog.quorumRules]]`).";
      };

      routes = lib.mkOption {
        type = lib.types.listOf (lib.types.submodule {
          options = {
            prefix = lib.mkOption {
              type = lib.types.str;
              description = "Object key prefix routed to this backend credential.";
            };
            cred = lib.mkOption {
              type = lib.types.str;
              description = "Credential profile identifier for this prefix.";
            };
            bucket = lib.mkOption {
              type = lib.types.str;
              description = "Bucket identifier for this prefix.";
            };
            mode = lib.mkOption {
              type = lib.types.enum ["readWrite" "createSwap" "createOnly" "readOnly"];
              description = "Required `OpenMode` capability for this prefix.";
            };
          };
        });
        default = [];
        description = "Prefix-scoped store routes (`[[catalog.routes]]`).";
      };
    };

    compactor = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable the non-deleting `terrane-compact` L0 WAL to L1 catalog compactor service (UID 425).";
      };

      holder = lib.mkOption {
        type = lib.types.str;
        default = "terrane-compact";
        description = "Operator-facing holder prefix written into `<domain>/leases/compact`.";
      };

      snapshotKeyFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Clean non-root absolute path to the Snapshot authority Ed25519 signing seed file (readable only by UID 425).";
      };

      tsKeyFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Clean non-root absolute path to the Timestamp authority Ed25519 signing seed file (must differ from `snapshotKeyFile`).";
      };

      pollSeconds = lib.mkOption {
        type = lib.types.int;
        default = 60;
        description = "Polling interval in seconds between compaction and timestamp-refresh ticks.";
      };

      timestampTtl = lib.mkOption {
        type = lib.types.int;
        default = 300;
        description = "Short-TTL signed Timestamp validity duration in seconds.";
      };

      bloomBits = lib.mkOption {
        type = lib.types.int;
        default = 65536;
        description = "Hotcache Bloom filter size in bits.";
      };

      trustedTouchWriters = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Distinct non-empty writer token IDs trusted to emit `ns = \"access\"` LRU touches.";
      };
    };

    gc = {
      holder = lib.mkOption {
        type = lib.types.str;
        default = "terrane-gc";
        description = "Operator-facing holder prefix written into `gc/lease`.";
      };

      leaseTerm = lib.mkOption {
        type = lib.types.int;
        default = 300;
        description = "Collector lease term in seconds (`0 < leaseMargin < leaseTerm`).";
      };

      leaseMargin = lib.mkOption {
        type = lib.types.int;
        default = 30;
        description = "Collector lease `CLOCK_BOOTTIME` safety margin in seconds (`0 < leaseMargin < leaseTerm`).";
      };

      sweepSeconds = lib.mkOption {
        type = lib.types.int;
        default = 600;
        description = "Default sweep interval in seconds rendered into `[gc].sweepSeconds`.";
      };
    };

    collector = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable the `terrane-gc` garbage collector service.";
      };

      intervalSecs = lib.mkOption {
        type = lib.types.nullOr lib.types.int;
        default = null;
        description = "Optional legacy override for `aos.terrane.gc.sweepSeconds` (sleep interval in seconds between `terrane-gc` collection cycles).";
      };
    };

    cache = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable the paired `terrane-cached` and `terrane-seal` host cache daemons.";
      };

      directory = lib.mkOption {
        type = lib.types.str;
        default = "/var/cache/terrane";
        description = "Clean absolute host cache root directory.";
      };

      limit = lib.mkOption {
        type = lib.types.int;
        default = 68719476736;
        description = "Maximum host cache size in bytes.";
      };

      grace = lib.mkOption {
        type = lib.types.int;
        default = 600;
        description = "Seconds an unleased host cache entry is retained before eviction.";
      };

      projectId = lib.mkOption {
        type = lib.types.int;
        default = 422;
        description = "Nonzero ext4 project quota identifier bound to `cache.directory` during root pre-start setup.";
      };

      domains = lib.mkOption {
        type = lib.types.attrsOf (lib.types.submodule {
          options = {
            domain = lib.mkOption {
              type = lib.types.str;
              description = "Disclosure domain name (`public` or `private/<name>`) served by this isolated `(terrane-cached, terrane-seal)` pair.";
            };

            limit = lib.mkOption {
              type = lib.types.int;
              default = 68719476736;
              description = "Maximum domain host cache size in bytes.";
            };

            grace = lib.mkOption {
              type = lib.types.int;
              default = 600;
              description = "Seconds an unleased domain cache entry is retained before eviction.";
            };

            projectId = lib.mkOption {
              type = lib.types.int;
              description = "Nonzero ext4 project quota identifier unique to this disclosure domain cache root.";
            };

            extraTiers = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [];
              description = "Read-only local `--tier` directories dedicated exclusively to this domain (must never be shared across distinct domains).";
            };
          };
        });
        default = {};
        description = "Per-domain isolated `(terrane-cached, terrane-seal)` daemon pairs keyed by slug (e.g. `public`, `private-team-a`), placing sockets under `<ipcDir>/domains/<slug>/{cache,seal}.sock` and roots under `<cache.directory>/domains/<slug>`.";
      };
    };

    fuseMount = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable the unprivileged network-less `terrane-fuse` read-only mount server.";
      };

      indexPath = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Clean absolute path to the validated binary structural index served by `terrane-fuse`.";
      };

      mountpoint = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Clean absolute mountpoint directory attached by `terrane-fuse`.";
      };

      mode = lib.mkOption {
        type = lib.types.enum ["pinned" "following"];
        default = "pinned";
        description = "Reader mode for `terrane-fuse`: `pinned` serves one immutable index, while `following` reloads replacements on `SIGHUP` via atomic `MOVE_MOUNT_BENEATH` swap.";
      };

      leaseId = lib.mkOption {
        type = lib.types.nullOr lib.types.int;
        default = null;
        description = "Optional explicit host-cache lease identifier; when null, `terrane-fuse` acquires and releases its own lease automatically.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isNonRootCleanAbsolutePath cfg.ipcDir;
        message = "aos.terrane.ipcDir must be a clean non-root absolute path";
      }
      {
        assertion = storeLocationMatchesKind;
        message = "aos.terrane.storeLocation scheme must match aos.terrane.storeKind (directory -> file:///..., bucket -> s3://... or gs://..., gateway -> https://...)";
      }
      {
        assertion = builtins.length cfg.issuers > 0;
        message = "aos.terrane.issuers must contain at least one 32-byte Ed25519 issuer public key";
      }
      {
        assertion = builtins.all isLowerHex64 cfg.issuers;
        message = "every entry in aos.terrane.issuers must be 64 lowercase hexadecimal characters";
      }
      {
        assertion = builtins.length (lib.unique cfg.issuers) == builtins.length cfg.issuers;
        message = "aos.terrane.issuers entries must be unique";
      }
      {
        assertion = !(cfg.storeKind == "gateway" && cfg.gateway.enable);
        message = "aos.terrane.gateway.enable cannot be true when aos.terrane.storeKind = \"gateway\" (terraned cannot use another gateway as its home tier)";
      }
      {
        assertion = !cfg.gateway.enable || cfg.gateway.address != "";
        message = "aos.terrane.gateway.address must not be empty when the gateway is enabled";
      }
      {
        assertion = tlsPaired;
        message = "aos.terrane.gateway.tlsCert and tlsKey must be configured together";
      }
      {
        assertion = cfg.gateway.tlsCert == null || isNonRootCleanAbsolutePath cfg.gateway.tlsCert;
        message = "aos.terrane.gateway.tlsCert must be a clean non-root absolute path";
      }
      {
        assertion = cfg.gateway.tlsKey == null || isNonRootCleanAbsolutePath cfg.gateway.tlsKey;
        message = "aos.terrane.gateway.tlsKey must be a clean non-root absolute path";
      }
      {
        assertion = cfg.gateway.maxPack > 0;
        message = "aos.terrane.gateway.maxPack must be positive";
      }
      {
        assertion =
          cfg.gateway.reapiUnixSocket
          == null
          || (
            isCleanAbsolutePath cfg.gateway.reapiUnixSocket
            && builtins.dirOf cfg.gateway.reapiUnixSocket != "/run"
          );
        message = "aos.terrane.gateway.reapiUnixSocket must be a clean absolute path in a dedicated subdirectory (e.g. /run/terraned/reapi/reapi.sock), not directly under /run";
      }
      {
        assertion =
          cfg.gateway.reapiUnixSocket
          == null
          || builtins.match "0?[0-7]{2}0" cfg.gateway.reapiUnixMode != null;
        message = "aos.terrane.gateway.reapiUnixMode must be an octal mode with zero world permission bits (e.g. \"0660\" or \"0600\")";
      }
      {
        assertion = cfg.gateway.reapiUnixSocket == null || cfg.gateway.reapiUnixGroup != "";
        message = "aos.terrane.gateway.reapiUnixGroup must be non-empty when reapiUnixSocket is set";
      }
      {
        assertion = builtins.all (uid: uid >= 0) cfg.gateway.reapiUnixAllowedUids;
        message = "every entry in aos.terrane.gateway.reapiUnixAllowedUids must be a non-negative UID";
      }
      {
        assertion = builtins.all (gid: gid >= 0) cfg.gateway.reapiUnixAllowedGids;
        message = "every entry in aos.terrane.gateway.reapiUnixAllowedGids must be a non-negative GID";
      }
      {
        assertion = builtins.all (
          domain:
            isValidCacheDomainName domain
            && isNonRootCleanAbsolutePath cfg.gateway.reapiDomainTokens.${domain}
        ) (builtins.attrNames cfg.gateway.reapiDomainTokens);
        message = "every entry in aos.terrane.gateway.reapiDomainTokens must map a valid domain (`public` or `private/<name>`) to a clean non-root absolute tokenFile path";
      }
      {
        assertion = !cfg.collector.enable || effectiveGcSweepSeconds > 0;
        message = "aos.terrane.gc.sweepSeconds (and optional collector.intervalSecs override) must be positive";
      }
      {
        assertion =
          !cfg.collector.enable
          || cfg.storeKind == "directory"
          || (cfg.storeKind == "bucket" && (lib.hasPrefix "s3://" cfg.storeLocation || lib.hasPrefix "gs://" cfg.storeLocation));
        message = "aos.terrane.collector requires storeKind = \"directory\" or an s3:// or gs:// bucket storeLocation";
      }
      {
        assertion =
          !cfg.cache.enable
          || (
            isNonRootCleanAbsolutePath cfg.cache.directory
            && cfg.cache.limit > 0
            && cfg.cache.grace >= 0
            && cfg.cache.projectId > 0
          );
        message = "aos.terrane.cache requires a non-root clean absolute directory, positive limit, non-negative grace, and positive projectId";
      }
      {
        assertion =
          !cfg.cache.enable
          || cfg.storeKind == "directory"
          || (cfg.storeKind == "bucket" && (lib.hasPrefix "s3://" cfg.storeLocation || lib.hasPrefix "gs://" cfg.storeLocation));
        message = "aos.terrane.cache requires storeKind = \"directory\" or an s3:// or gs:// bucket storeLocation";
      }
      {
        assertion = !cfg.fuseMount.enable || cfg.cache.enable;
        message = "aos.terrane.fuseMount.enable requires aos.terrane.cache.enable";
      }
      {
        assertion =
          !cfg.fuseMount.enable
          || (cfg.fuseMount.indexPath != null && isNonRootCleanAbsolutePath cfg.fuseMount.indexPath);
        message = "aos.terrane.fuseMount.indexPath must be a clean non-root absolute path when fuseMount is enabled";
      }
      {
        assertion =
          !cfg.fuseMount.enable
          || (cfg.fuseMount.mountpoint != null && isNonRootCleanAbsolutePath cfg.fuseMount.mountpoint);
        message = "aos.terrane.fuseMount.mountpoint must be a clean non-root absolute path when fuseMount is enabled";
      }
      {
        assertion = cfg.environmentFile == null || isNonRootCleanAbsolutePath cfg.environmentFile;
        message = "aos.terrane.environmentFile must be a clean non-root absolute path";
      }
      {
        assertion = builtins.all (tier: locationMatchesKind tier.kind tier.location) cfg.extraTiers;
        message = "every entry in aos.terrane.extraTiers must have a location scheme matching its kind (directory/shared -> file:///..., bucket -> s3://... or gs://..., gateway -> https://...)";
      }
      {
        assertion = builtins.all (exp: isValidExposureView exp.view) cfg.exposures;
        message = "every entry in aos.terrane.exposures must have a non-empty view starting with heads/, tags/, jobs/, or blake3:<64-hex> without a trailing colon";
      }
      {
        assertion = builtins.all (exp: !(isCommitView exp.view && exp.writer != null)) cfg.exposures;
        message = "commit views (blake3:...) in aos.terrane.exposures must be read-only (writer = null)";
      }
      {
        assertion = builtins.all (exp: !(isCommitView exp.view && exp.reader == "following")) cfg.exposures;
        message = "commit views (blake3:...) in aos.terrane.exposures cannot use reader = \"following\"";
      }
      {
        assertion = builtins.all (exp: isValidDomain exp.domain) cfg.exposures;
        message = "every entry in aos.terrane.exposures must name `public` or a valid private domain (1-63 chars from [a-z0-9.-], not `.` or `..`)";
      }
      {
        assertion =
          builtins.all (
            exp:
              if isMountedSurface exp.surface
              then isNonRootCleanAbsolutePath exp.endpoint
              else exp.endpoint != ""
          )
          cfg.exposures;
        message = "every entry in aos.terrane.exposures must have a clean non-root absolute endpoint for mount/image surfaces or a non-empty endpoint for protocol surfaces";
      }
      {
        assertion =
          builtins.length (lib.unique (map (exp: exp.endpoint) cfg.exposures))
          == builtins.length cfg.exposures;
        message = "aos.terrane.exposures endpoints must be unique";
      }
      {
        assertion = builtins.all (exp: isNonRootCleanAbsolutePath exp.tokenFile) cfg.exposures;
        message = "every entry in aos.terrane.exposures must specify a clean non-root absolute tokenFile path";
      }
      {
        assertion = builtins.all (exp: exp.surface != "image" || exp.writer == null) cfg.exposures;
        message = "image exposures in aos.terrane.exposures must be read-only (writer = null)";
      }
      {
        assertion = builtins.all (exp: !(isMountedSurface exp.surface) || cfg.cache.enable) cfg.exposures;
        message = "mount and image exposures in aos.terrane.exposures require aos.terrane.cache.enable";
      }
      {
        assertion = let
          mountedDomains = lib.unique (
            map (exp: exp.domain) (builtins.filter (exp: isMountedSurface exp.surface) cfg.exposures)
          );
        in
          !cfg.cache.enable || builtins.length mountedDomains <= 1;
        message = "single legacy [cache] in aos.terrane cannot serve mounted exposures across multiple domains (Terrane.Config.Problem.legacyCacheMultiDomain)";
      }
      {
        assertion =
          builtins.all (
            exp:
              exp.retention == null || (isExpiringSurface exp.surface && exp.retention > 0)
          )
          cfg.exposures;
        message = "retention in aos.terrane.exposures must be positive and is only valid on nix, reapi, oci, and actions surfaces";
      }
      {
        assertion =
          builtins.all (
            exp:
              exp.quotaBytes == null || (isExpiringSurface exp.surface && exp.quotaBytes > 0)
          )
          cfg.exposures;
        message = "quotaBytes in aos.terrane.exposures must be positive and is only valid on nix, reapi, oci, and actions surfaces";
      }
      {
        assertion =
          builtins.all (
            exp:
              exp.freshness == null || isValidFreshness exp.freshness
          )
          cfg.exposures;
        message = "freshness in aos.terrane.exposures must be `monotonic` or `strict:<positive-int>`";
      }
      {
        assertion = cfg.gateway.maxScanLimit > 0;
        message = "aos.terrane.gateway.maxScanLimit must be positive";
      }
      {
        assertion =
          cfg.gateway.accessTouchTokenFile
          == null
          || isNonRootCleanAbsolutePath cfg.gateway.accessTouchTokenFile;
        message = "aos.terrane.gateway.accessTouchTokenFile must be a clean non-root absolute path";
      }
      {
        assertion =
          cfg.timing.writerTtl
          > 0
          && cfg.timing.readerTtl > 0
          && cfg.timing.listLag >= 0
          && cfg.timing.grace > 0
          && cfg.timing.variantTtl > 0
          && (cfg.timing.writerTtl + 2 * cfg.timing.listLag) < cfg.timing.grace
          && (cfg.timing.readerTtl + 2 * cfg.timing.listLag) < cfg.timing.grace;
        message = "aos.terrane.timing must satisfy positive TTLs/grace and `writerTtl + 2 * listLag < grace` and `readerTtl + 2 * listLag < grace`";
      }
      {
        assertion =
          !cfg.catalog.enable
          || (cfg.catalog.catalogId != null && isLowerHex32 cfg.catalog.catalogId);
        message = "aos.terrane.catalog.catalogId must be 32 lowercase hexadecimal characters when catalog is enabled";
      }
      {
        assertion =
          !cfg.catalog.enable
          || (
            builtins.length cfg.catalog.snapshotKeys
            > 0
            && builtins.all isLowerHex64 cfg.catalog.snapshotKeys
            && builtins.length (lib.unique cfg.catalog.snapshotKeys) == builtins.length cfg.catalog.snapshotKeys
          );
        message = "aos.terrane.catalog.snapshotKeys must be a non-empty list of unique 64-char lowercase hex keys";
      }
      {
        assertion =
          !cfg.catalog.enable
          || (
            builtins.length cfg.catalog.tsKeys
            > 0
            && builtins.all isLowerHex64 cfg.catalog.tsKeys
            && builtins.length (lib.unique cfg.catalog.tsKeys) == builtins.length cfg.catalog.tsKeys
          );
        message = "aos.terrane.catalog.tsKeys must be a non-empty list of unique 64-char lowercase hex keys";
      }
      {
        assertion =
          !cfg.catalog.enable
          || (cfg.catalog.compactLeaseMargin > 0 && cfg.catalog.compactLeaseMargin < cfg.catalog.compactLeaseTerm);
        message = "aos.terrane.catalog must satisfy 0 < compactLeaseMargin < compactLeaseTerm";
      }
      {
        assertion =
          !cfg.catalog.enable
          || cfg.catalog.minFreshness == null
          || cfg.catalog.minFreshness > 0;
        message = "aos.terrane.catalog.minFreshness must be null or a positive integer";
      }
      {
        assertion =
          !cfg.catalog.enable
          || builtins.all (
            rule:
              rule.labelKey
              != ""
              && rule.labelValue != ""
              && rule.threshold > 0
              && rule.threshold <= builtins.length rule.authorizedEndorsers
              && builtins.all isLowerHex64 rule.authorizedEndorsers
              && builtins.length (lib.unique rule.authorizedEndorsers) == builtins.length rule.authorizedEndorsers
          )
          cfg.catalog.quorumRules;
        message = "every entry in aos.terrane.catalog.quorumRules must have non-empty labelKey/labelValue, unique 64-hex endorsers, and 1 <= threshold <= len(authorizedEndorsers)";
      }
      {
        assertion = let
          ruleKeys = map (rule: builtins.toJSON [rule.labelKey rule.labelValue]) cfg.catalog.quorumRules;
        in
          !cfg.catalog.enable
          || builtins.length (lib.unique ruleKeys) == builtins.length ruleKeys;
        message = "aos.terrane.catalog.quorumRules (labelKey, labelValue) pairs must be unique";
      }
      {
        assertion =
          !cfg.catalog.enable
          || builtins.all (
            route:
              (route.prefix == "" || lib.hasSuffix "/" route.prefix)
              && route.cred != ""
              && route.bucket != ""
          )
          cfg.catalog.routes;
        message = "every entry in aos.terrane.catalog.routes must have a boundary-valid prefix (empty or ending with `/`) and non-empty cred and bucket";
      }
      {
        assertion = let
          prefixes = map (route: route.prefix) cfg.catalog.routes;
        in
          !cfg.catalog.enable
          || builtins.length (lib.unique prefixes) == builtins.length prefixes;
        message = "aos.terrane.catalog.routes prefixes must be unique";
      }
      {
        assertion =
          !cfg.compactor.enable
          || (
            cfg.compactor.holder
            != ""
            && cfg.compactor.snapshotKeyFile != null
            && isNonRootCleanAbsolutePath cfg.compactor.snapshotKeyFile
            && cfg.compactor.tsKeyFile != null
            && isNonRootCleanAbsolutePath cfg.compactor.tsKeyFile
            && cfg.compactor.snapshotKeyFile != cfg.compactor.tsKeyFile
            && cfg.compactor.pollSeconds > 0
            && cfg.compactor.timestampTtl > 0
            && cfg.compactor.bloomBits > 0
            && builtins.all (w: w != "") cfg.compactor.trustedTouchWriters
            && builtins.length (lib.unique cfg.compactor.trustedTouchWriters) == builtins.length cfg.compactor.trustedTouchWriters
          );
        message = "aos.terrane.compactor requires a non-empty holder, distinct clean non-root absolute snapshotKeyFile and tsKeyFile, positive pollSeconds/timestampTtl/bloomBits, and unique non-empty trustedTouchWriters";
      }
      {
        assertion =
          !cfg.compactor.enable
          || cfg.storeKind == "directory"
          || (cfg.storeKind == "bucket" && (lib.hasPrefix "s3://" cfg.storeLocation || lib.hasPrefix "gs://" cfg.storeLocation));
        message = "aos.terrane.compactor requires storeKind = \"directory\" or an s3:// or gs:// bucket storeLocation";
      }
      {
        assertion =
          cfg.gc.holder
          != ""
          && cfg.gc.leaseMargin > 0
          && cfg.gc.leaseMargin < cfg.gc.leaseTerm
          && cfg.gc.sweepSeconds > 0;
        message = "aos.terrane.gc requires non-empty holder, 0 < leaseMargin < leaseTerm, and positive sweepSeconds";
      }
      {
        assertion = !cfg.fuseMount.enable || cfg.fuseMount.leaseId == null || cfg.fuseMount.leaseId > 0;
        message = "aos.terrane.fuseMount.leaseId must be null or positive when fuseMount is enabled";
      }
      {
        assertion = builtins.all isValidDomainCacheSlug domainCacheNames;
        message = "every key in aos.terrane.cache.domains must be 1-63 lowercase ASCII letters, digits, or hyphens";
      }
      {
        assertion = builtins.all (slug: isValidCacheDomainName cfg.cache.domains.${slug}.domain) domainCacheNames;
        message = "every entry in aos.terrane.cache.domains must specify domain `public` or `private/<name>`";
      }
      {
        assertion =
          builtins.all (
            slug:
              cfg.cache.domains.${slug}.limit
              > 0
              && cfg.cache.domains.${slug}.grace >= 0
              && cfg.cache.domains.${slug}.projectId > 0
          )
          domainCacheNames;
        message = "every entry in aos.terrane.cache.domains requires positive limit, non-negative grace, and positive projectId";
      }
      {
        assertion = builtins.length (lib.unique domainCacheProjectIds) == builtins.length domainCacheProjectIds;
        message = "every domain cache in aos.terrane.cache.domains must use a distinct ext4 projectId";
      }
      {
        assertion = builtins.all isCleanAbsolutePath domainCacheAllTiers;
        message = "every extraTier path in aos.terrane.cache.domains must be a clean absolute path";
      }
      {
        assertion = builtins.length (lib.unique domainCacheAllTiers) == builtins.length domainCacheAllTiers;
        message = "distinct domains in aos.terrane.cache.domains must never share --tier directories";
      }
    ];

    environment.systemPackages = [pkgs.terrane pkgs.composefs];

    environment.etc."terrane/config.toml".text = renderedConfig;
    environment.etc."sysusers.d/terrane.conf".text =
      lib.concatStringsSep "\n" sysusersLines + "\n";
    environment.etc."tmpfiles.d/terrane.conf".text =
      lib.concatStringsSep "\n" tmpfilesLines + "\n";

    aos.users.groups = {
      terraned = {
        gid = 420;
        members = lib.optionals (cfg.storeKind == "directory") ["terrane-gc" "terrane-cache" "terrane-compact"];
      };
      terrane-gc = {
        gid = 421;
        members = [];
      };
      terrane-cache = {
        gid = 422;
        members = ["terrane-seal" "terrane-fuse"];
      };
      terrane-seal = {
        gid = 423;
        members = [];
      };
      terrane-fuse = {
        gid = 424;
        members = [];
      };
      terrane-compact = {
        gid = 425;
        members = [];
      };
      terrane-reapi = {
        gid = 426;
        members = ["terraned"];
      };
    };

    aos.users.users = {
      terraned = {
        uid = 420;
        group = "terraned";
        home = "/";
        shell = "/sbin/nologin";
        description = "Terrane HTTP gateway daemon";
        extraGroups = ["terrane-reapi"];
      };
      terrane-gc = {
        uid = 421;
        group = "terrane-gc";
        home = "/";
        shell = "/sbin/nologin";
        description = "Terrane garbage collector daemon";
        extraGroups = lib.optionals (cfg.storeKind == "directory") ["terraned"];
      };
      terrane-cache = {
        uid = 422;
        group = "terrane-cache";
        home = "/";
        shell = "/sbin/nologin";
        description = "Terrane host cache daemon";
        extraGroups = lib.optionals (cfg.storeKind == "directory") ["terraned"];
      };
      terrane-seal = {
        uid = 423;
        group = "terrane-seal";
        home = "/";
        shell = "/sbin/nologin";
        description = "Terrane fs-verity sealer daemon";
        extraGroups = ["terrane-cache"];
      };
      terrane-fuse = {
        uid = 424;
        group = "terrane-fuse";
        home = "/";
        shell = "/sbin/nologin";
        description = "Terrane read-only FUSE server";
        extraGroups = ["terrane-cache"];
      };
      terrane-compact = {
        uid = 425;
        group = "terrane-compact";
        home = "/";
        shell = "/sbin/nologin";
        description = "Terrane L0 WAL to L1 catalog compactor";
        extraGroups = lib.optionals (cfg.storeKind == "directory") ["terraned"];
      };
    };

    systemd.services = lib.mkMerge [
      {
        terrane-accounts = {
          description = "Terrane system accounts and tmpfiles initialization";
          wantedBy = ["multi-user.target"];
          after = ["local-fs.target"];
          before = [
            "terraned.service"
            "terrane-gc.service"
            "terrane-compact.service"
            "terrane-cache-setup.service"
            "terrane-seal.service"
            "terrane-cached.service"
            "terrane-fuse.service"
          ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = "yes";
          };
          script = ''
            set -eu
            ${pkgs.systemd}/bin/systemd-sysusers /etc/sysusers.d/terrane.conf
            ${pkgs.systemd}/bin/systemd-tmpfiles --create /etc/tmpfiles.d/terrane.conf
          '';
        };
      }
      (lib.mkIf cfg.gateway.enable {
        terraned = {
          description = "Terrane HTTP gateway and protocol surfaces";
          wantedBy = ["multi-user.target"];
          after = ["network-online.target" "systemd-tmpfiles-setup.service" "terrane-accounts.service"];
          requires = ["terrane-accounts.service"];
          serviceConfig =
            commonHardening
            // environmentFileConfig
            // {
              Type = "simple";
              User = "terraned";
              Group = "terraned";
              RestrictAddressFamilies = ["AF_INET" "AF_INET6" "AF_UNIX"];
              Restart = "on-failure";
              RestartSec = 2;
            }
            // lib.optionalAttrs (cfg.storeKind == "directory" || cfg.gateway.reapiUnixSocket != null) {
              UMask = "0007";
              ReadWritePaths =
                lib.optional (cfg.storeKind == "directory") localStorePath
                ++ lib.optional (cfg.gateway.reapiUnixSocket != null) (builtins.dirOf cfg.gateway.reapiUnixSocket);
            }
            // lib.optionalAttrs (cfg.gateway.reapiUnixSocket != null && cfg.gateway.reapiUnixGroup != "terraned") {
              SupplementaryGroups = [cfg.gateway.reapiUnixGroup];
            };
          script = ''
            exec ${pkgs.terrane}/bin/terraned --config /etc/terrane/config.toml${reapiUnixArgs}
          '';
        };
      })
      (lib.mkIf cfg.collector.enable {
        terrane-gc = {
          description = "Terrane two-mark garbage collector";
          wantedBy = ["multi-user.target"];
          after =
            ["network-online.target" "systemd-tmpfiles-setup.service" "terrane-accounts.service"]
            ++ lib.optionals cfg.gateway.enable ["terraned.service"];
          requires = ["terrane-accounts.service"];
          serviceConfig =
            commonHardening
            // environmentFileConfig
            // {
              Type = "simple";
              User = "terrane-gc";
              Group = "terrane-gc";
              RestrictAddressFamilies = ["AF_INET" "AF_INET6" "AF_UNIX"];
              Restart = "on-failure";
              RestartSec = 5;
            }
            // lib.optionalAttrs (cfg.storeKind == "directory") {
              SupplementaryGroups = ["terraned"];
              UMask = "0007";
              ReadWritePaths = [localStorePath];
            };
          script = ''
            exec ${pkgs.terrane}/bin/terrane-gc --config /etc/terrane/config.toml ${collectorArgs}
          '';
        };
      })
      (lib.mkIf cfg.compactor.enable {
        terrane-compact = {
          description = "Terrane L0 WAL to L1 catalog compactor";
          wantedBy = ["multi-user.target"];
          after =
            ["network-online.target" "systemd-tmpfiles-setup.service" "terrane-accounts.service"]
            ++ lib.optionals cfg.gateway.enable ["terraned.service"];
          requires = ["terrane-accounts.service"];
          serviceConfig =
            commonHardening
            // environmentFileConfig
            // {
              Type = "simple";
              User = "terrane-compact";
              Group = "terrane-compact";
              RestrictAddressFamilies = ["AF_INET" "AF_INET6" "AF_UNIX"];
              ReadOnlyPaths = [
                cfg.compactor.snapshotKeyFile
                cfg.compactor.tsKeyFile
              ];
              Restart = "on-failure";
              RestartSec = 5;
            }
            // lib.optionalAttrs (cfg.storeKind == "directory") {
              SupplementaryGroups = ["terraned"];
              UMask = "0007";
              ReadWritePaths = [localStorePath];
            };
          script = ''
            exec ${pkgs.terrane}/bin/terrane-compact --config /etc/terrane/config.toml
          '';
        };
      })
      (lib.mkIf cfg.cache.enable {
        terrane-cache-setup = {
          description = "Terrane host cache project-quota and directory layout initialization";
          wantedBy = ["multi-user.target"];
          after = ["local-fs.target" "systemd-tmpfiles-setup.service" "terrane-accounts.service"];
          requires = ["terrane-accounts.service"];
          before = ["terrane-seal.service" "terrane-cached.service"];
          serviceConfig =
            setupHardening
            // {
              Type = "oneshot";
              RemainAfterExit = "yes";
              RestrictAddressFamilies = ["AF_UNIX"];
              ReadWritePaths = [
                "-${cfg.cache.directory}"
                "-${cfg.ipcDir}"
              ];
              ExecStartPre = [
                setupIpcDirCommand
              ];
              ExecStart = setupRootCommand;
            };
        };

        terrane-seal = {
          description = "Terrane network-less fs-verity file sealer";
          wantedBy = ["multi-user.target"];
          after = ["local-fs.target" "terrane-accounts.service" "terrane-cache-setup.service"];
          requires = ["terrane-accounts.service" "terrane-cache-setup.service"];
          partOf = ["terrane-cached.service"];
          serviceConfig =
            commonHardening
            // {
              Type = "simple";
              User = "terrane-seal";
              Group = "terrane-seal";
              SupplementaryGroups = ["terrane-cache"];
              PrivateNetwork = "yes";
              RestrictAddressFamilies = ["AF_UNIX"];
              # Mount the domain cache root as a single ReadWritePaths entry so
              # atomic `linkat(staging -> sealed)` and `renameat(sealed -> pending)`
              # stay on one VFS mount (separate subdirectory bind mounts trigger EXDEV).
              # Unix DAC ownership (`423` vs `422`, mode `0700`/`2700`/`2750`)
              # strictly prevents `terrane-seal` from writing `chunks/`, `quarantine/`,
              # or `state/`.
              ReadWritePaths = [
                cfg.cache.directory
                cfg.ipcDir
              ];
              Restart = "on-failure";
              RestartSec = 2;
            };
          script = ''
            exec ${pkgs.terrane}/bin/terrane-seal \
              --socket ${lib.escapeShellArg "${cfg.ipcDir}/seal.sock"} \
              --root ${lib.escapeShellArg cfg.cache.directory} \
              --cache-uid 422
          '';
        };

        terrane-cached = {
          description = "Terrane host content cache daemon";
          wantedBy = ["multi-user.target"];
          after = ["local-fs.target" "terrane-accounts.service" "terrane-cache-setup.service" "terrane-seal.service"];
          requires = ["terrane-accounts.service" "terrane-cache-setup.service"];
          bindsTo = ["terrane-seal.service"];
          partOf = ["terrane-seal.service"];
          serviceConfig =
            commonHardening
            // environmentFileConfig
            // runtimeDirConfig
            // {
              Type = "simple";
              User = "terrane-cache";
              Group = "terrane-cache";
              UMask = "0007";
              RestrictAddressFamilies = ["AF_UNIX" "AF_INET" "AF_INET6"];
              # Mount the domain cache root as a single ReadWritePaths entry so
              # atomic `renameat(chunks -> quarantine)` stays on one VFS mount
              # while Unix DAC ownership prevents `terrane-cached` from writing
              # sealer-owned `staging/`, `sealed/`, or `pending/`.
              ReadWritePaths =
                [
                  cfg.cache.directory
                  cfg.ipcDir
                ]
                ++ lib.optionals (cfg.storeKind == "directory") [localStorePath];
              Restart = "on-failure";
              RestartSec = 2;
            }
            // lib.optionalAttrs (localExtraTierPaths != []) {
              ReadOnlyPaths = localExtraTierPaths;
            }
            // lib.optionalAttrs (cfg.storeKind == "directory") {
              SupplementaryGroups = ["terraned"];
            };
          script = ''
            exec ${pkgs.terrane}/bin/terrane-cached \
              --socket ${lib.escapeShellArg "${cfg.ipcDir}/cache.sock"} \
              --sealer-socket ${lib.escapeShellArg "${cfg.ipcDir}/seal.sock"} \
              --root ${lib.escapeShellArg cfg.cache.directory} \
              --limit-bytes ${toString cfg.cache.limit} \
              --grace-secs ${toString cfg.cache.grace} \
              --store ${lib.escapeShellArg cfg.storeLocation} \
              --sealer-uid 423 \
              --reader-uid 424${lib.optionalString ((options.aos ? sandbox) && config.aos.sandbox.enable) " \\\n              --reader-uid 0"}${extraTierArgs}
          '';
        };
      })
      (lib.mkIf (domainCacheNames != []) (
        lib.mkMerge (map (slug: mkDomainCacheServices slug cfg.cache.domains.${slug}) domainCacheNames)
      ))
      (lib.mkIf cfg.fuseMount.enable {
        terrane-fuse = {
          description = "Terrane read-only FUSE server";
          wantedBy = ["multi-user.target"];
          after = ["terrane-accounts.service" "terrane-cached.service"];
          requires = ["terrane-accounts.service"];
          bindsTo = ["terrane-cached.service"];
          # Deliberately omit ALL systemd directives that create a private
          # `CLONE_NEWNS` + `MS_SLAVE` mount namespace (`ProtectSystem`,
          # `ProtectHome`, `PrivateTmp`, `ProtectKernelModules`,
          # `ProtectControlGroups`, `PrivateDevices`, and `PrivateNetwork`,
          # which creates a mount namespace to remount `/sys` for the netns):
          # any private mount namespace prevents the FUSE mount (and
          # following-mode `MOVE_MOUNT_BENEATH` swaps) from propagating into
          # the host mount namespace. Network-less isolation is enforced via
          # `RestrictAddressFamilies = ["AF_UNIX"]` (seccomp-bpf).
          serviceConfig =
            {
              Type = "simple";
              User = "terrane-fuse";
              Group = "terrane-fuse";
              SupplementaryGroups = ["terrane-cache"];
              NoNewPrivileges = "yes";
              LockPersonality = "yes";
              MemoryDenyWriteExecute = "yes";
              RestrictAddressFamilies = ["AF_UNIX"];
              DevicePolicy = "closed";
              DeviceAllow = ["/dev/fuse rw"];
              AmbientCapabilities = ["CAP_SYS_ADMIN"];
              CapabilityBoundingSet = ["CAP_SYS_ADMIN"];
              Restart = "on-failure";
              RestartSec = 2;
            }
            // lib.optionalAttrs (cfg.fuseMount.mode == "following") {
              ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
            };
          script = ''
            exec ${pkgs.terrane}/bin/terrane-fuse \
              --index ${lib.escapeShellArg cfg.fuseMount.indexPath} \
              --mountpoint ${lib.escapeShellArg cfg.fuseMount.mountpoint} \
              --cache-socket ${lib.escapeShellArg "${cfg.ipcDir}/cache.sock"} \
              --mode ${cfg.fuseMount.mode} \
              --passthrough${lib.optionalString (cfg.fuseMount.leaseId != null) " --lease ${toString cfg.fuseMount.leaseId}"}
          '';
        };
      })
    ];
  };
}
