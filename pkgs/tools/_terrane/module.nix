##! Native AOS package module for `terrane`.
##!
##! Provisions the six distinct Terrane system accounts (`terraned`,
##! `terrane-gc`, `terrane-cache`, `terrane-seal`, `terrane-fuse`,
##! `terrane-compact`) and seven groups (`420..426`), renders
##! `/etc/terrane/config.toml`, establishes required directories, and wires
##! privilege-separated native `aos.services` units so golden-image hosts can
##! declare Terrane services directly from `host.nix` once `"terrane"` is
##! installed.
{
  config,
  lib,
  options,
  package,
  dependencies,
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
    host != "" && builtins.match "([a-z0-9.-]+(:[0-9]+)?|\\[[0-9a-fA-F:]+\\](:[0-9]+)?)" host != null;

  isPathPrefix = parent: child:
    parent == child || lib.hasPrefix "${parent}/" child;

  hasNestedPaths = dirs:
    if builtins.length dirs < 2
    then false
    else let
      indices = lib.range 0 (builtins.length dirs - 1);
    in
      builtins.any (
        i:
          builtins.any (
            j:
              i != j && isPathPrefix (builtins.elemAt dirs i) (builtins.elemAt dirs j)
          )
          indices
      )
      indices;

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

  extraTierArgList =
    lib.concatMap (path: ["--tier" path]) localExtraTierPaths;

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

  renderDomainCache = slug: let
    domCfg = cfg.cache.domains.${slug};
    configDomain =
      if domCfg.domain == "public"
      then "public"
      else lib.removePrefix "private/" domCfg.domain;
  in ''
    [[caches]]
    domain = ${builtins.toJSON configDomain}
    directory = ${builtins.toJSON domCfg.directory}
    limit = ${toString domCfg.limit}
    grace = ${toString domCfg.grace}
    maxInodes = ${toString domCfg.maxInodes}
    projectId = ${toString domCfg.projectId}
    ${lib.optionalString (domCfg.tokenFile != null) "tokenFile = ${builtins.toJSON domCfg.tokenFile}\n"}'';

  # Render `[[caches]]` when per-domain isolated host caches are declared;
  # otherwise render the single legacy `[cache]` table so `[cache]` and
  # `[[caches]]` are never emitted together (`Terrane.Config.Problem.BothCacheAndCaches`).
  cacheBlock =
    if domainCacheNames != []
    then "\n" + lib.concatStringsSep "\n" (map renderDomainCache domainCacheNames)
    else
      lib.optionalString cfg.cache.enable ''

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
    ${lib.optionalString (cfg.gateway.defaultSelector != null) "defaultSelector = ${builtins.toJSON cfg.gateway.defaultSelector}\n"}${lib.optionalString (cfg.gateway.accessTouchTokenFile != null) "accessTouchTokenFile = ${builtins.toJSON cfg.gateway.accessTouchTokenFile}\n"}${lib.optionalString (cfg.gateway.surfaceBearerTokens != null) "surfaceBearerTokens = ${builtins.toJSON cfg.gateway.surfaceBearerTokens}\n"}'';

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

  domainCacheNames = builtins.attrNames cfg.cache.domains;

  isValidDomainCacheSlug = slug:
    builtins.stringLength slug
    >= 1
    && builtins.stringLength slug <= 134
    && builtins.match "[a-z0-9-]+" slug != null;

  isValidCacheDomainName = domain:
    domain
    == "public"
    || (
      lib.hasPrefix "private/" domain
      && isValidDomain (lib.removePrefix "private/" domain)
      && (lib.removePrefix "private/" domain) != "public"
    );

  domainCacheDirectories =
    lib.optionals cfg.cache.enable [cfg.cache.directory]
    ++ map (slug: cfg.cache.domains.${slug}.directory) domainCacheNames;

  domainCacheDomainNames = map (slug: cfg.cache.domains.${slug}.domain) domainCacheNames;

  domainCacheProjectIds =
    lib.optionals cfg.cache.enable [cfg.cache.projectId]
    ++ map (slug: cfg.cache.domains.${slug}.projectId) domainCacheNames;

  domainCacheAllTiers =
    lib.concatMap (slug: cfg.cache.domains.${slug}.extraTiers) domainCacheNames;

  standardParentDirs = ["/" "/var" "/var/lib" "/var/cache" "/run" "/mnt" "/tmp" "/etc"];

  traversableParentDirs = lib.unique (
    builtins.filter (dir: !(builtins.elem dir standardParentDirs)) (
      lib.optional (cfg.storeKind == "directory") (builtins.dirOf localStorePath)
      ++ lib.optional cfg.cache.enable (builtins.dirOf cfg.cache.directory)
      ++ map (slug: builtins.dirOf cfg.cache.domains.${slug}.directory) domainCacheNames
      ++ lib.optional (cfg.fuseMount.enable && cfg.fuseMount.mountpoint != null) (builtins.dirOf cfg.fuseMount.mountpoint)
    )
  );

  tmpfilesLines =
    map (dir: "d ${dir} 0755 root root - -") traversableParentDirs
    ++ [
      "d ${cfg.ipcDir} 3770 terrane-cache terrane-cache - -"
    ]
    ++ lib.optionals (domainCacheNames != []) [
      "d ${cfg.ipcDir}/domains 3770 terrane-cache terrane-cache - -"
    ]
    ++ lib.concatMap (slug: [
      "d ${cfg.ipcDir}/domains/${slug} 3770 terrane-cache terrane-cache - -"
      "d ${cfg.cache.domains.${slug}.directory} 0750 terrane-cache terrane-cache - -"
    ])
    domainCacheNames
    ++ lib.optionals (cfg.storeKind == "directory") [
      "d ${localStorePath} 2770 terraned terraned - -"
      # Dedicated collector state subtree owned exclusively by UID 421
      # (`terrane-gc`) so `terraned`, `terrane-compact`, and `terrane-cached`
      # cannot modify GC lease or tombstone metadata.
      "d ${localStorePath}/gc 2770 terrane-gc terrane-gc - -"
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

  reapiDomainTokenArgList = lib.concatMap (
    domain: ["--reapi-domain-token" "${domain}=${cfg.gateway.reapiDomainTokens.${domain}}"]
  ) (builtins.attrNames cfg.gateway.reapiDomainTokens);

  reapiUnixArgList =
    lib.optionals (cfg.gateway.reapiUnixSocket != null) (
      [
        "--reapi-unix-socket"
        cfg.gateway.reapiUnixSocket
        "--reapi-unix-mode"
        cfg.gateway.reapiUnixMode
      ]
      ++ lib.concatMap (uid: ["--reapi-unix-allowed-uid" (toString uid)]) cfg.gateway.reapiUnixAllowedUids
      ++ lib.concatMap (gid: ["--reapi-unix-allowed-gid" (toString gid)]) cfg.gateway.reapiUnixAllowedGids
    )
    ++ reapiDomainTokenArgList;

  collectorArgList =
    if cfg.storeKind == "directory"
    then ["--fs-root" localStorePath]
    else if lib.hasPrefix "gs://" cfg.storeLocation
    then
      ["--gs-bucket" gsBucket]
      ++ lib.optionals (gsPrefix != "") ["--gs-prefix" gsPrefix]
    else
      ["--s3-bucket" s3Bucket]
      ++ lib.optionals (s3Prefix != "") ["--s3-prefix" s3Prefix];

  command = path: arguments: {
    executable = {
      inherit path arguments;
    };
    ignore_failure = false;
  };

  ignoreFailureCommand = path: arguments: {
    executable = {
      inherit path arguments;
    };
    ignore_failure = true;
  };

  cfgFile = path: mode: content: {
    input = {
      inherit path mode content;
    };
  };

  roleEnvironmentFile = roleFile:
    if roleFile != null
    then roleFile
    else cfg.environmentFile;

  roleEnvFiles = roleFile: let
    eff = roleEnvironmentFile roleFile;
  in
    lib.optional (eff != null) {
      source = eff;
      optional = false;
    };

  # Effective per-role `EnvironmentFile` assignments for enabled roles in
  # `bucket` mode, checked below so distinct `Terrane.Programs` capabilities
  # (`CreateOnly`, `CreateSwap`, `ReadWrite`, `ReadOnly`) never share one
  # credential file.
  activeBucketRoleEnvFiles = lib.optionals (cfg.storeKind == "bucket") (
    lib.optional (cfg.gateway.enable && roleEnvironmentFile cfg.gateway.environmentFile != null)
    (roleEnvironmentFile cfg.gateway.environmentFile)
    ++ lib.optional (cfg.compactor.enable && roleEnvironmentFile cfg.compactor.environmentFile != null)
    (roleEnvironmentFile cfg.compactor.environmentFile)
    ++ lib.optional (cfg.collector.enable && roleEnvironmentFile cfg.collector.environmentFile != null)
    (roleEnvironmentFile cfg.collector.environmentFile)
    ++ lib.optional (cfg.cache.enable && roleEnvironmentFile cfg.cache.environmentFile != null)
    (roleEnvironmentFile cfg.cache.environmentFile)
    ++ builtins.filter (f: f != null) (
      map (slug: roleEnvironmentFile cfg.cache.domains.${slug}.environmentFile) domainCacheNames
    )
  );

  notifySupervision = {
    startup_protocol = "notification";
    notification_access = "main-process";
  };

  isValidMemoryMax = value:
    value == "infinity" || builtins.match "([1-9][0-9]*|0)([BKMGT]?)" value != null;

  parseMemoryMax = value:
    if value == "infinity"
    then {kind = "unbounded";}
    else let
      match = builtins.match "([1-9][0-9]*|0)([BKMGT]?)" value;
      multipliers = {
        "" = 1;
        "B" = 1;
        "K" = 1024;
        "M" = 1048576;
        "G" = 1073741824;
        "T" = 1099511627776;
      };
    in
      if match == null
      then throw "Invalid Terrane memoryMax value '${value}': expected bytes with optional B/K/M/G/T suffix or \"infinity\"."
      else {
        kind = "maximum";
        value = (builtins.fromJSON (builtins.elemAt match 0)) * multipliers.${builtins.elemAt match 1};
      };

  memoryMaxResources = value: {
    memory_max_bytes = parseMemoryMax value;
  };

  allocatorEnvironment = {
    variables = {
      MALLOC_MMAP_THRESHOLD_ = "131072";
      MALLOC_ARENA_MAX = "2";
    };
    search_path = [];
  };

  storeGcInaccessibleMount = lib.optional (cfg.storeKind == "directory") {
    name = "store-gc-inaccessible";
    source = "${localStorePath}/gc";
    access = "inaccessible";
    optional = true;
  };

  # Privileged pre-start hardening for `terrane-cache-setup`, retaining root
  # capabilities, block-device access for `quotactl`, and SGID bit creation.
  setupHardening = {
    allow_privilege_escalation = false;
    ambient_privileges = [];
    privilege_bounds.kind = "unrestricted";
    resource_control_delegation = false;
    resource_control_access = "read-only";
    device_access_scope = "shared";
    host_clock_mutation = false;
    host_name_mutation = false;
    operating_system_log_access = false;
    operating_system_extension_access = false;
    operating_system_tunable_access = false;
    lock_execution_personality = true;
    writable_executable_memory = false;
    remove_interprocess_communication = false;
    isolation_domains = [];
    isolation_domain_creation = "denied";
    network_families = ["local"];
    memory_pressure_adjustment = 0;
    permit_realtime = false;
    # Permit SGID inheritance (`02700`/`02750`/`02770`/`3770`) for cross-UID
    # group sharing on `sealed/`, `staging/`, and shared directory stores.
    permit_elevated_file_identity = true;
    process_visibility = "all";
    operation_architectures = [];
    operation_allow = [];
    operation_deny = [];
    denied_operation_action = "return-permission-denied";
    operation_profile = "privileged";
    isolated_identity_mapping = "none";
  };

  # Tightened hardening shared by the unprivileged long-running daemons.
  commonHardening =
    setupHardening
    // {
      privilege_bounds = {
        kind = "restricted";
        privileges = [];
      };
      device_access_scope = "private";
      network_families = ["ipv4" "ipv6" "local"];
      process_visibility = "self";
      operation_profile = "system-service";
    };

  sealHardening =
    commonHardening
    // {
      network_families = ["local"];
    };

  # Deliberately disable systemd options that imply a private `CLONE_NEWNS` +
  # `MS_SLAVE` mount namespace (`ProtectControlGroups`, `ProtectKernelModules`,
  # `ProtectKernelTunables`, `ProtectKernelLogs`) so the FUSE mount and
  # following-mode `MOVE_MOUNT_BENEATH` swaps propagate into the host mount
  # namespace, and allow `@mount` + `capset` so `terrane-fuse` can mount/detach
  # FUSE and drop `CAP_SYS_ADMIN` immediately after mounting.
  fuseHardening =
    commonHardening
    // {
      ambient_privileges = ["administer-host"];
      privilege_bounds = {
        kind = "restricted";
        privileges = ["administer-host"];
      };
      resource_control_access = "host";
      device_access_scope = "shared";
      operating_system_log_access = true;
      operating_system_extension_access = true;
      operating_system_tunable_access = true;
      network_families = ["local"];
      process_visibility = "all";
      operation_allow = ["mount" "set-process-privileges"];
    };

  setupIsolation = {
    privilege = "privileged";
    filesystem = "read-only-system";
    home_access = "inaccessible";
    network = "host";
    process_visibility = "host";
    termination_scope = "all-processes";
    temporary_directory = "private";
    devices = [];
    host_paths = [];
    permit_core_dumps = false;
  };

  accountsIsolation =
    setupIsolation
    // {
      filesystem = "host";
      home_access = "host";
      temporary_directory = "shared";
    };

  commonIsolation = {
    privilege = "unprivileged";
    filesystem = "read-only-system";
    home_access = "inaccessible";
    network = "host";
    process_visibility = "private";
    termination_scope = "all-processes";
    temporary_directory = "private";
    devices = [];
    host_paths = [];
    permit_core_dumps = false;
  };

  sealIsolation =
    commonIsolation
    // {
      network = "private";
    };

  # Deliberately keep host mount/network namespaces so FUSE mounts and
  # following-mode `MOVE_MOUNT_BENEATH` swaps propagate into the host mount
  # namespace; network-less isolation is enforced via `network_families = ["local"]`.
  # Grant `/dev/fuse` through `isolation.devices` (which renders
  # `DevicePolicy=closed` + `DeviceAllow="/dev/fuse" rw`) rather than
  # `char-fuse` (`fuse` is Linux misc device `10:229`, not in `/proc/devices`).
  fuseIsolation = {
    privilege = "unprivileged";
    filesystem = "host";
    home_access = "host";
    network = "host";
    process_visibility = "host";
    termination_scope = "all-processes";
    temporary_directory = "shared";
    devices = [
      {
        source = "/dev/fuse";
        read = true;
        write = true;
        create_node = false;
      }
    ];
    host_paths = [];
    permit_core_dumps = false;
  };

  identityOps = config.aos.abilities.identity.operations;
  fileEffects = config.aos.abilities.configuration.operations.file.effects;
  dirEffects = config.aos.abilities.filesystem.operations.directory.effects;
  serviceEffects = config.aos.abilities.serviceManagement.operations.realize.effects;

  indexedReadOnlyMounts = prefix: paths:
    lib.imap (index: path: {
      name = "${prefix}-${toString index}";
      source = path;
      access = "read-only";
    })
    paths;

  mkDomainCacheServices = slug: domCfg: let
    domRoot = domCfg.directory;
    domIpc = "${cfg.ipcDir}/domains/${slug}";
    domTierArgList = lib.concatMap (path: ["--tier" path]) domCfg.extraTiers;
    setupUnit = "terrane-cache-setup-${slug}";
    sealUnit = "terrane-seal-${slug}";
    cacheUnit = "terrane-cached-${slug}";
  in {
    ${setupUnit} = {
      enable = true;
      autoStart = true;
      activationAfter = [
        serviceEffects.terrane-accounts.outputs.resource
        dirEffects.terrane-ipc.outputs.resource
        dirEffects."terrane-cache-domain-${slug}".outputs.resource
      ];
      lifecycle = {
        description = "Terrane domain cache (${domCfg.domain}) quota and layout initialization";
        execution_model = "oneshot";
        start_mode = "enqueue";
        environment_files = [];
        condition = [];
        pre_start = [
          (command "${dependencies.coreutils}/bin/install" [
            "-d"
            "-m"
            "3770"
            "-o"
            "422"
            "-g"
            "422"
            domIpc
          ])
        ];
        start = [
          (command "${package}/bin/terrane-cached" [
            "--setup-root"
            "--root"
            domRoot
            "--project-id"
            (toString domCfg.projectId)
            "--limit-bytes"
            (toString domCfg.limit)
            "--seal-uid"
            "423"
            "--cache-uid"
            "422"
            "--cache-gid"
            "422"
          ])
        ];
        post_start = [];
        stop = [];
        post_stop = [];
        restart = "never";
        restart_delay_millis = 0;
        remain_after_exit = true;
        start_timeout_millis = 30000;
        stop_timeout_millis = 30000;
      };
      dependencies = {
        after = ["local-fs.target" "systemd-tmpfiles-setup.service" "terrane-accounts.service"];
        requires = ["terrane-accounts.service"];
        before = ["${sealUnit}.service" "${cacheUnit}.service"];
        wanted_by = ["multi-user.target"];
      };
      storage.mounts = [
        {
          name = "domain-cache-root";
          source = domRoot;
          access = "read-write";
        }
        {
          name = "domain-ipc";
          source = domIpc;
          access = "read-write";
        }
      ];
      isolation = setupIsolation;
      policy.hardening = setupHardening;
    };

    ${sealUnit} = {
      enable = true;
      autoStart = true;
      activationAfter = [
        serviceEffects.terrane-accounts.outputs.resource
        serviceEffects.${setupUnit}.outputs.resource
      ];
      lifecycle = {
        description = "Terrane network-less fs-verity sealer (${domCfg.domain})";
        execution_model = "foreground";
        start_mode = "enqueue";
        environment_files = [];
        condition = [];
        pre_start = [];
        start = [
          (command "${package}/bin/terrane-seal" [
            "--socket"
            "${domIpc}/seal.sock"
            "--root"
            domRoot
            "--cache-uid"
            "422"
          ])
        ];
        post_start = [];
        stop = [];
        post_stop = [];
        restart = "on-failure";
        restart_delay_millis = 2000;
        remain_after_exit = false;
        start_timeout_millis = 30000;
        stop_timeout_millis = 30000;
      };
      supervision = notifySupervision;
      resources = memoryMaxResources domCfg.sealMemoryMax;
      dependencies = {
        after = ["local-fs.target" "terrane-accounts.service" "${setupUnit}.service"];
        requires = ["terrane-accounts.service" "${setupUnit}.service"];
        part_of = ["${cacheUnit}.service"];
        wanted_by = ["multi-user.target"];
      };
      identity = {
        principal = identityOps.principal.effects.terrane-seal.outputs.name;
        primary_group = identityOps.group.effects.terrane-seal.outputs.name;
        supplementary_groups = [identityOps.group.effects.terrane-cache.outputs.name];
        ephemeral = false;
        file_creation_mask = "0022";
      };
      storage.mounts = [
        {
          name = "domain-cache-root";
          source = domRoot;
          access = "read-write";
        }
        {
          name = "domain-ipc";
          source = domIpc;
          access = "read-write";
        }
      ];
      isolation = sealIsolation;
      policy.hardening = sealHardening;
    };

    ${cacheUnit} = {
      enable = true;
      autoStart = true;
      activationAfter =
        [
          serviceEffects.terrane-accounts.outputs.resource
          serviceEffects.${setupUnit}.outputs.resource
          serviceEffects.${sealUnit}.outputs.resource
        ]
        ++ lib.optional (cfg.storeKind == "directory") dirEffects.terrane-store.outputs.resource;
      lifecycle = {
        description = "Terrane host content cache daemon (${domCfg.domain})";
        execution_model = "foreground";
        start_mode = "enqueue";
        environment_files = roleEnvFiles domCfg.environmentFile;
        condition = [];
        pre_start = [];
        start = [
          (command "${package}/bin/terrane-cached" (
            [
              "--socket"
              "${domIpc}/cache.sock"
              "--sealer-socket"
              "${domIpc}/seal.sock"
              "--root"
              domRoot
              "--domain"
              domCfg.domain
              "--limit-bytes"
              (toString domCfg.limit)
              "--grace-secs"
              (toString domCfg.grace)
              "--store"
              cfg.storeLocation
              "--sealer-uid"
              "423"
              "--reader-uid"
              "424"
            ]
            ++ lib.optionals ((options.aos ? sandbox) && config.aos.sandbox.enable) ["--reader-uid" "0"]
            ++ domTierArgList
          ))
        ];
        post_start = [];
        stop = [];
        post_stop = [];
        restart = "on-failure";
        restart_delay_millis = 2000;
        remain_after_exit = false;
        start_timeout_millis = 30000;
        stop_timeout_millis = 30000;
      };
      supervision = notifySupervision;
      resources = memoryMaxResources domCfg.memoryMax;
      dependencies = {
        after = ["local-fs.target" "terrane-accounts.service" "${setupUnit}.service" "${sealUnit}.service"];
        requires = ["terrane-accounts.service" "${setupUnit}.service"];
        binds_to = ["${sealUnit}.service"];
        part_of = ["${sealUnit}.service"];
        wanted_by = ["multi-user.target"];
      };
      identity = {
        principal = identityOps.principal.effects.terrane-cache.outputs.name;
        primary_group = identityOps.group.effects.terrane-cache.outputs.name;
        supplementary_groups = lib.optional (cfg.storeKind == "directory") identityOps.group.effects.terraned.outputs.name;
        ephemeral = false;
        file_creation_mask = "0007";
      };
      storage.mounts =
        [
          {
            name = "domain-cache-root";
            source = domRoot;
            access = "read-write";
          }
          {
            name = "domain-ipc";
            source = domIpc;
            access = "read-write";
          }
        ]
        ++ lib.optional (cfg.storeKind == "directory") {
          name = "store";
          source = localStorePath;
          access = "read-only";
        }
        ++ storeGcInaccessibleMount
        ++ indexedReadOnlyMounts "tier" domCfg.extraTiers;
      isolation = commonIsolation;
      policy.hardening = commonHardening;
    };
  };
in {
  imports = [./options.nix];

  config = lib.mkIf (cfg.enable && (config.aos.boot.stage or "host") == "host") {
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
        assertion = cfg.gateway.environmentFile == null || isNonRootCleanAbsolutePath cfg.gateway.environmentFile;
        message = "aos.terrane.gateway.environmentFile must be a clean non-root absolute path";
      }
      {
        assertion = cfg.compactor.environmentFile == null || isNonRootCleanAbsolutePath cfg.compactor.environmentFile;
        message = "aos.terrane.compactor.environmentFile must be a clean non-root absolute path";
      }
      {
        assertion = cfg.collector.environmentFile == null || isNonRootCleanAbsolutePath cfg.collector.environmentFile;
        message = "aos.terrane.collector.environmentFile must be a clean non-root absolute path";
      }
      {
        assertion = cfg.cache.environmentFile == null || isNonRootCleanAbsolutePath cfg.cache.environmentFile;
        message = "aos.terrane.cache.environmentFile must be a clean non-root absolute path";
      }
      {
        assertion =
          builtins.all (
            slug:
              cfg.cache.domains.${slug}.environmentFile
              == null
              || isNonRootCleanAbsolutePath cfg.cache.domains.${slug}.environmentFile
          )
          domainCacheNames;
        message = "every environmentFile in aos.terrane.cache.domains must be a clean non-root absolute path";
      }
      {
        assertion =
          builtins.length (lib.unique activeBucketRoleEnvFiles)
          == builtins.length activeBucketRoleEnvFiles;
        message = "in bucket mode, distinct Terrane roles (gateway, compactor, collector, cache) must not share the same EnvironmentFile (configure role-scoped *.environmentFile paths matching Terrane.Programs)";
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
        assertion = builtins.all (exp: !(isMountedSurface exp.surface) || cfg.cache.enable || domainCacheNames != []) cfg.exposures;
        message = "mount and image exposures in aos.terrane.exposures require aos.terrane.cache.enable or aos.terrane.cache.domains";
      }
      {
        assertion = let
          mountedDomains = lib.unique (
            map (exp: exp.domain) (builtins.filter (exp: isMountedSurface exp.surface) cfg.exposures)
          );
        in
          !(cfg.cache.enable && domainCacheNames == []) || builtins.length mountedDomains <= 1;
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
          cfg.gateway.surfaceBearerTokens
          == null
          || isNonRootCleanAbsolutePath cfg.gateway.surfaceBearerTokens;
        message = "aos.terrane.gateway.surfaceBearerTokens must be a clean non-root absolute path";
      }
      {
        assertion =
          isValidMemoryMax cfg.gateway.memoryMax
          && isValidMemoryMax cfg.compactor.memoryMax
          && isValidMemoryMax cfg.collector.memoryMax
          && isValidMemoryMax cfg.cache.memoryMax
          && isValidMemoryMax cfg.cache.sealMemoryMax
          && isValidMemoryMax cfg.fuseMount.memoryMax
          && builtins.all (slug: isValidMemoryMax cfg.cache.domains.${slug}.memoryMax && isValidMemoryMax cfg.cache.domains.${slug}.sealMemoryMax) domainCacheNames;
        message = "every Terrane memoryMax/sealMemoryMax option must be \"infinity\" or a non-negative integer with optional B/K/M/G/T suffix";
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
        message = "every key in aos.terrane.cache.domains must be 1-134 lowercase ASCII letters, digits, or hyphens";
      }
      {
        assertion = builtins.all (slug: isValidCacheDomainName cfg.cache.domains.${slug}.domain) domainCacheNames;
        message = "every entry in aos.terrane.cache.domains must specify domain `public` or `private/<name>`";
      }
      {
        assertion =
          builtins.length (lib.unique domainCacheDomainNames)
          == builtins.length domainCacheDomainNames;
        message = "every entry in aos.terrane.cache.domains must serve a distinct disclosure domain";
      }
      {
        assertion =
          builtins.all (
            slug:
              isNonRootCleanAbsolutePath cfg.cache.domains.${slug}.directory
              && cfg.cache.domains.${slug}.limit > 0
              && cfg.cache.domains.${slug}.grace >= 0
              && cfg.cache.domains.${slug}.maxInodes > 0
              && cfg.cache.domains.${slug}.projectId > 0
              && (cfg.cache.domains.${slug}.tokenFile == null || isNonRootCleanAbsolutePath cfg.cache.domains.${slug}.tokenFile)
          )
          domainCacheNames;
        message = "every entry in aos.terrane.cache.domains requires a clean non-root absolute directory, positive limit/maxInodes/projectId, non-negative grace, and optional clean absolute tokenFile";
      }
      {
        assertion = !(hasNestedPaths domainCacheDirectories);
        message = "cache directories in aos.terrane.cache and aos.terrane.cache.domains must be distinct and must never nest inside one another";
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

    aos.abilities.identity.operations = {
      group.effects = {
        terraned = {
          lifetime = "persistent";
          input = {
            name = "terraned";
            requested_id = 420;
          };
        };
        terrane-gc = {
          lifetime = "persistent";
          input = {
            name = "terrane-gc";
            requested_id = 421;
          };
        };
        terrane-cache = {
          lifetime = "persistent";
          input = {
            name = "terrane-cache";
            requested_id = 422;
          };
        };
        terrane-seal = {
          lifetime = "persistent";
          input = {
            name = "terrane-seal";
            requested_id = 423;
          };
        };
        terrane-fuse = {
          lifetime = "persistent";
          input = {
            name = "terrane-fuse";
            requested_id = 424;
          };
        };
        terrane-compact = {
          lifetime = "persistent";
          input = {
            name = "terrane-compact";
            requested_id = 425;
          };
        };
        terrane-reapi = {
          lifetime = "persistent";
          input = {
            name = "terrane-reapi";
            requested_id = 426;
          };
        };
      };

      principal.effects = {
        terraned = {
          lifetime = "persistent";
          input = {
            name = "terraned";
            requested_id = 420;
            primary_group = identityOps.group.effects.terraned.outputs.name;
            description = "Terrane HTTP gateway daemon";
            home_directory = "/";
          };
        };
        terrane-gc = {
          lifetime = "persistent";
          input = {
            name = "terrane-gc";
            requested_id = 421;
            primary_group = identityOps.group.effects.terrane-gc.outputs.name;
            description = "Terrane garbage collector daemon";
            home_directory = "/";
          };
        };
        terrane-cache = {
          lifetime = "persistent";
          input = {
            name = "terrane-cache";
            requested_id = 422;
            primary_group = identityOps.group.effects.terrane-cache.outputs.name;
            description = "Terrane host cache daemon";
            home_directory = "/";
          };
        };
        terrane-seal = {
          lifetime = "persistent";
          input = {
            name = "terrane-seal";
            requested_id = 423;
            primary_group = identityOps.group.effects.terrane-seal.outputs.name;
            description = "Terrane fs-verity sealer daemon";
            home_directory = "/";
          };
        };
        terrane-fuse = {
          lifetime = "persistent";
          input = {
            name = "terrane-fuse";
            requested_id = 424;
            primary_group = identityOps.group.effects.terrane-fuse.outputs.name;
            description = "Terrane read-only FUSE server";
            home_directory = "/";
          };
        };
        terrane-compact = {
          lifetime = "persistent";
          input = {
            name = "terrane-compact";
            requested_id = 425;
            primary_group = identityOps.group.effects.terrane-compact.outputs.name;
            description = "Terrane L0 WAL to L1 catalog compactor";
            home_directory = "/";
          };
        };
      };

      membership.effects =
        {
          terrane-reapi-members = {
            lifetime = "persistent";
            input = {
              mode = "add";
              group = identityOps.group.effects.terrane-reapi.outputs.name;
              members = [identityOps.principal.effects.terraned.outputs.name];
            };
          };
          terrane-cache-members = {
            lifetime = "persistent";
            input = {
              mode = "add";
              group = identityOps.group.effects.terrane-cache.outputs.name;
              members = [
                identityOps.principal.effects.terrane-seal.outputs.name
                identityOps.principal.effects.terrane-fuse.outputs.name
              ];
            };
          };
        }
        // lib.optionalAttrs (cfg.storeKind == "directory") {
          terraned-store-members = {
            lifetime = "persistent";
            input = {
              mode = "add";
              group = identityOps.group.effects.terraned.outputs.name;
              members = [
                identityOps.principal.effects.terrane-gc.outputs.name
                identityOps.principal.effects.terrane-cache.outputs.name
                identityOps.principal.effects.terrane-compact.outputs.name
              ];
            };
          };
        };
    };

    aos.abilities.configuration.operations.file.effects = {
      terrane-config = cfgFile "/etc/terrane/config.toml" "0644" renderedConfig;
      terrane-sysusers = cfgFile "/etc/sysusers.d/terrane.conf" "0644" (lib.concatStringsSep "\n" sysusersLines + "\n");
      terrane-tmpfiles = cfgFile "/etc/tmpfiles.d/terrane.conf" "0644" (lib.concatStringsSep "\n" tmpfilesLines + "\n");
    };

    aos.abilities.filesystem.operations.directory.effects =
      {
        terrane-ipc.input = {
          path = cfg.ipcDir;
          mode = "3770";
          owner = identityOps.principal.effects.terrane-cache.outputs.name;
          group = identityOps.group.effects.terrane-cache.outputs.name;
        };
      }
      // lib.optionalAttrs (cfg.storeKind == "directory") {
        terrane-store = {
          lifetime = "persistent";
          input = {
            path = localStorePath;
            mode = "2770";
            owner = identityOps.principal.effects.terraned.outputs.name;
            group = identityOps.group.effects.terraned.outputs.name;
          };
        };
      }
      // lib.optionalAttrs cfg.cache.enable {
        terrane-cache-root = {
          lifetime = "persistent";
          input = {
            path = cfg.cache.directory;
            mode = "0750";
            owner = identityOps.principal.effects.terrane-cache.outputs.name;
            group = identityOps.group.effects.terrane-cache.outputs.name;
          };
        };
      }
      // lib.optionalAttrs (domainCacheNames != []) (
        builtins.listToAttrs (map (slug: {
            name = "terrane-cache-domain-${slug}";
            value = {
              lifetime = "persistent";
              input = {
                path = cfg.cache.domains.${slug}.directory;
                mode = "0750";
                owner = identityOps.principal.effects.terrane-cache.outputs.name;
                group = identityOps.group.effects.terrane-cache.outputs.name;
              };
            };
          })
          domainCacheNames)
      )
      // lib.optionalAttrs (cfg.fuseMount.enable && cfg.fuseMount.mountpoint != null) {
        terrane-fuse-mountpoint = {
          lifetime = "persistent";
          input = {
            path = cfg.fuseMount.mountpoint;
            mode = "0755";
            owner = identityOps.principal.effects.terrane-fuse.outputs.name;
            group = identityOps.group.effects.terrane-fuse.outputs.name;
          };
        };
      };

    aos.services = lib.mkMerge [
      {
        terrane-accounts = {
          enable = true;
          autoStart = true;
          activationInputs = [
            fileEffects.terrane-sysusers.outputs.resource
            fileEffects.terrane-tmpfiles.outputs.resource
          ];
          activationAfter =
            [
              identityOps.membership.effects.terrane-reapi-members.outputs.resource
              identityOps.membership.effects.terrane-cache-members.outputs.resource
              dirEffects.terrane-ipc.outputs.resource
            ]
            ++ lib.optional (cfg.storeKind == "directory") dirEffects.terrane-store.outputs.resource;
          lifecycle = {
            description = "Terrane system accounts and tmpfiles initialization";
            execution_model = "oneshot";
            environment_files = [];
            condition = [];
            pre_start = [
              (command "${dependencies.systemd}/bin/systemd-sysusers" ["/etc/sysusers.d/terrane.conf"])
            ];
            start = [
              (command "${dependencies.systemd}/bin/systemd-tmpfiles" ["--create" "/etc/tmpfiles.d/terrane.conf"])
            ];
            post_start = [];
            stop = [];
            post_stop = [];
            restart = "never";
            restart_delay_millis = 0;
            remain_after_exit = true;
            start_timeout_millis = 30000;
            stop_timeout_millis = 30000;
          };
          dependencies = {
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
            wanted_by = ["multi-user.target"];
          };
          isolation = accountsIsolation;
          policy.hardening = setupHardening;
        };
      }

      (lib.mkIf cfg.gateway.enable {
        terraned = {
          enable = true;
          autoStart = true;
          activationInputs = [fileEffects.terrane-config.outputs.resource];
          activationAfter =
            [serviceEffects.terrane-accounts.outputs.resource]
            ++ lib.optional (cfg.storeKind == "directory") dirEffects.terrane-store.outputs.resource;
          lifecycle = {
            description = "Terrane HTTP gateway and protocol surfaces";
            execution_model = "foreground";
            start_mode = "enqueue";
            environment_files = roleEnvFiles cfg.gateway.environmentFile;
            condition = [];
            pre_start = [];
            start = [
              (command "${package}/bin/terraned" (
                ["--config" "/etc/terrane/config.toml"] ++ reapiUnixArgList
              ))
            ];
            post_start = [];
            stop = [];
            post_stop = [];
            restart = "on-failure";
            restart_delay_millis = 2000;
            remain_after_exit = false;
            start_timeout_millis = 30000;
            stop_timeout_millis = 30000;
          };
          supervision = notifySupervision;
          environment = allocatorEnvironment;
          resources = memoryMaxResources cfg.gateway.memoryMax;
          dependencies = {
            after = ["network-online.target" "systemd-tmpfiles-setup.service" "terrane-accounts.service"];
            requires = ["terrane-accounts.service"];
            wanted_by = ["multi-user.target"];
          };
          identity = {
            principal = identityOps.principal.effects.terraned.outputs.name;
            primary_group = identityOps.group.effects.terraned.outputs.name;
            supplementary_groups = lib.optional (cfg.gateway.reapiUnixSocket != null && cfg.gateway.reapiUnixGroup != "terraned") cfg.gateway.reapiUnixGroup;
            ephemeral = false;
            file_creation_mask =
              if cfg.storeKind == "directory" || cfg.gateway.reapiUnixSocket != null
              then "0007"
              else "0022";
          };
          storage.mounts =
            lib.optional (cfg.storeKind == "directory") {
              name = "store";
              source = localStorePath;
              access = "read-write";
            }
            ++ storeGcInaccessibleMount
            ++ lib.optional (cfg.gateway.reapiUnixSocket != null) {
              name = "reapi-socket-dir";
              source = builtins.dirOf cfg.gateway.reapiUnixSocket;
              access = "read-write";
            };
          isolation = commonIsolation;
          policy.hardening = commonHardening;
        };
      })

      (lib.mkIf cfg.collector.enable {
        terrane-gc = {
          enable = true;
          autoStart = true;
          activationInputs = [fileEffects.terrane-config.outputs.resource];
          activationAfter =
            [serviceEffects.terrane-accounts.outputs.resource]
            ++ lib.optional (cfg.storeKind == "directory") dirEffects.terrane-store.outputs.resource;
          lifecycle = {
            description = "Terrane two-mark garbage collector";
            execution_model = "foreground";
            start_mode = "enqueue";
            environment_files = roleEnvFiles cfg.collector.environmentFile;
            condition = [];
            pre_start = [];
            start = [
              (command "${package}/bin/terrane-gc" (
                ["--config" "/etc/terrane/config.toml"] ++ collectorArgList
              ))
            ];
            post_start = [];
            stop = [];
            post_stop = [];
            restart = "on-failure";
            restart_delay_millis = 5000;
            remain_after_exit = false;
            start_timeout_millis = 30000;
            stop_timeout_millis = 30000;
          };
          supervision = notifySupervision;
          environment = allocatorEnvironment;
          resources = memoryMaxResources cfg.collector.memoryMax;
          dependencies = {
            after =
              ["network-online.target" "systemd-tmpfiles-setup.service" "terrane-accounts.service"]
              ++ lib.optionals cfg.gateway.enable ["terraned.service"];
            requires = ["terrane-accounts.service"];
            wanted_by = ["multi-user.target"];
          };
          identity = {
            principal = identityOps.principal.effects.terrane-gc.outputs.name;
            primary_group = identityOps.group.effects.terrane-gc.outputs.name;
            supplementary_groups = lib.optional (cfg.storeKind == "directory") identityOps.group.effects.terraned.outputs.name;
            ephemeral = false;
            file_creation_mask =
              if cfg.storeKind == "directory"
              then "0007"
              else "0022";
          };
          storage.mounts = lib.optional (cfg.storeKind == "directory") {
            name = "store";
            source = localStorePath;
            access = "read-write";
          };
          isolation = commonIsolation;
          policy.hardening = commonHardening;
        };
      })

      (lib.mkIf cfg.compactor.enable {
        terrane-compact = {
          enable = true;
          autoStart = true;
          activationInputs = [fileEffects.terrane-config.outputs.resource];
          activationAfter =
            [serviceEffects.terrane-accounts.outputs.resource]
            ++ lib.optional (cfg.storeKind == "directory") dirEffects.terrane-store.outputs.resource;
          lifecycle = {
            description = "Terrane L0 WAL to L1 catalog compactor";
            execution_model = "foreground";
            start_mode = "enqueue";
            environment_files = roleEnvFiles cfg.compactor.environmentFile;
            condition = [];
            pre_start = [];
            start = [
              (command "${package}/bin/terrane-compact" ["--config" "/etc/terrane/config.toml" "--all-domains"])
            ];
            post_start = [];
            stop = [];
            post_stop = [];
            restart = "on-failure";
            restart_delay_millis = 5000;
            remain_after_exit = false;
            start_timeout_millis = 30000;
            stop_timeout_millis = 30000;
          };
          supervision = notifySupervision;
          environment = allocatorEnvironment;
          resources = memoryMaxResources cfg.compactor.memoryMax;
          dependencies = {
            after =
              ["network-online.target" "systemd-tmpfiles-setup.service" "terrane-accounts.service"]
              ++ lib.optionals cfg.gateway.enable ["terraned.service"];
            requires = ["terrane-accounts.service"];
            wanted_by = ["multi-user.target"];
          };
          identity = {
            principal = identityOps.principal.effects.terrane-compact.outputs.name;
            primary_group = identityOps.group.effects.terrane-compact.outputs.name;
            supplementary_groups = lib.optional (cfg.storeKind == "directory") identityOps.group.effects.terraned.outputs.name;
            ephemeral = false;
            file_creation_mask =
              if cfg.storeKind == "directory"
              then "0007"
              else "0022";
          };
          storage.mounts =
            [
              {
                name = "snapshot-key";
                source = cfg.compactor.snapshotKeyFile;
                access = "read-only";
              }
              {
                name = "timestamp-key";
                source = cfg.compactor.tsKeyFile;
                access = "read-only";
              }
            ]
            ++ lib.optional (cfg.storeKind == "directory") {
              name = "store";
              source = localStorePath;
              access = "read-write";
            }
            ++ storeGcInaccessibleMount;
          isolation = commonIsolation;
          policy.hardening = commonHardening;
        };
      })

      (lib.mkIf cfg.cache.enable {
        terrane-cache-setup = {
          enable = true;
          autoStart = true;
          activationAfter = [
            serviceEffects.terrane-accounts.outputs.resource
            dirEffects.terrane-cache-root.outputs.resource
            dirEffects.terrane-ipc.outputs.resource
          ];
          lifecycle = {
            description = "Terrane host cache project-quota and directory layout initialization";
            execution_model = "oneshot";
            start_mode = "enqueue";
            environment_files = [];
            condition = [];
            pre_start = [
              (command "${dependencies.coreutils}/bin/install" [
                "-d"
                "-m"
                "3770"
                "-o"
                "422"
                "-g"
                "422"
                cfg.ipcDir
              ])
            ];
            start = [
              (command "${package}/bin/terrane-cached" [
                "--setup-root"
                "--root"
                cfg.cache.directory
                "--project-id"
                (toString cfg.cache.projectId)
                "--limit-bytes"
                (toString cfg.cache.limit)
                "--seal-uid"
                "423"
                "--cache-uid"
                "422"
                "--cache-gid"
                "422"
              ])
            ];
            post_start = [];
            stop = [];
            post_stop = [];
            restart = "never";
            restart_delay_millis = 0;
            remain_after_exit = true;
            start_timeout_millis = 30000;
            stop_timeout_millis = 30000;
          };
          dependencies = {
            after = ["local-fs.target" "systemd-tmpfiles-setup.service" "terrane-accounts.service"];
            requires = ["terrane-accounts.service"];
            before = ["terrane-seal.service" "terrane-cached.service"];
            wanted_by = ["multi-user.target"];
          };
          storage.mounts = [
            {
              name = "cache-root";
              source = cfg.cache.directory;
              access = "read-write";
            }
            {
              name = "ipc";
              source = cfg.ipcDir;
              access = "read-write";
            }
          ];
          isolation = setupIsolation;
          policy.hardening = setupHardening;
        };

        terrane-seal = {
          enable = true;
          autoStart = true;
          activationAfter = [
            serviceEffects.terrane-accounts.outputs.resource
            serviceEffects.terrane-cache-setup.outputs.resource
          ];
          lifecycle = {
            description = "Terrane network-less fs-verity file sealer";
            execution_model = "foreground";
            start_mode = "enqueue";
            environment_files = [];
            condition = [];
            pre_start = [];
            start = [
              (command "${package}/bin/terrane-seal" [
                "--socket"
                "${cfg.ipcDir}/seal.sock"
                "--root"
                cfg.cache.directory
                "--cache-uid"
                "422"
              ])
            ];
            post_start = [];
            stop = [];
            post_stop = [];
            restart = "on-failure";
            restart_delay_millis = 2000;
            remain_after_exit = false;
            start_timeout_millis = 30000;
            stop_timeout_millis = 30000;
          };
          supervision = notifySupervision;
          resources = memoryMaxResources cfg.cache.sealMemoryMax;
          dependencies = {
            after = ["local-fs.target" "terrane-accounts.service" "terrane-cache-setup.service"];
            requires = ["terrane-accounts.service" "terrane-cache-setup.service"];
            part_of = ["terrane-cached.service"];
            wanted_by = ["multi-user.target"];
          };
          identity = {
            principal = identityOps.principal.effects.terrane-seal.outputs.name;
            primary_group = identityOps.group.effects.terrane-seal.outputs.name;
            supplementary_groups = [identityOps.group.effects.terrane-cache.outputs.name];
            ephemeral = false;
            file_creation_mask = "0022";
          };
          storage.mounts = [
            {
              name = "cache-root";
              source = cfg.cache.directory;
              access = "read-write";
            }
            {
              name = "ipc";
              source = cfg.ipcDir;
              access = "read-write";
            }
          ];
          isolation = sealIsolation;
          policy.hardening = sealHardening;
        };

        terrane-cached = {
          enable = true;
          autoStart = true;
          activationAfter =
            [
              serviceEffects.terrane-accounts.outputs.resource
              serviceEffects.terrane-cache-setup.outputs.resource
              serviceEffects.terrane-seal.outputs.resource
            ]
            ++ lib.optional (cfg.storeKind == "directory") dirEffects.terrane-store.outputs.resource;
          lifecycle = {
            description = "Terrane host content cache daemon";
            execution_model = "foreground";
            start_mode = "enqueue";
            environment_files = roleEnvFiles cfg.cache.environmentFile;
            condition = [];
            pre_start = [];
            start = [
              (command "${package}/bin/terrane-cached" (
                [
                  "--socket"
                  "${cfg.ipcDir}/cache.sock"
                  "--sealer-socket"
                  "${cfg.ipcDir}/seal.sock"
                  "--root"
                  cfg.cache.directory
                  "--limit-bytes"
                  (toString cfg.cache.limit)
                  "--grace-secs"
                  (toString cfg.cache.grace)
                  "--store"
                  cfg.storeLocation
                  "--sealer-uid"
                  "423"
                  "--reader-uid"
                  "424"
                ]
                ++ lib.optionals ((options.aos ? sandbox) && config.aos.sandbox.enable) ["--reader-uid" "0"]
                ++ extraTierArgList
              ))
            ];
            post_start = [];
            stop = [];
            post_stop = [];
            restart = "on-failure";
            restart_delay_millis = 2000;
            remain_after_exit = false;
            start_timeout_millis = 30000;
            stop_timeout_millis = 30000;
          };
          supervision = notifySupervision;
          resources = memoryMaxResources cfg.cache.memoryMax;
          dependencies = {
            after = ["local-fs.target" "terrane-accounts.service" "terrane-cache-setup.service" "terrane-seal.service"];
            requires = ["terrane-accounts.service" "terrane-cache-setup.service"];
            binds_to = ["terrane-seal.service"];
            part_of = ["terrane-seal.service"];
            wanted_by = ["multi-user.target"];
          };
          identity = {
            principal = identityOps.principal.effects.terrane-cache.outputs.name;
            primary_group = identityOps.group.effects.terrane-cache.outputs.name;
            supplementary_groups = lib.optional (cfg.storeKind == "directory") identityOps.group.effects.terraned.outputs.name;
            ephemeral = false;
            file_creation_mask = "0007";
          };
          storage.mounts =
            [
              {
                name = "cache-root";
                source = cfg.cache.directory;
                access = "read-write";
              }
              {
                name = "ipc";
                source = cfg.ipcDir;
                access = "read-write";
              }
            ]
            ++ lib.optional (cfg.storeKind == "directory") {
              name = "store";
              source = localStorePath;
              access = "read-only";
            }
            ++ storeGcInaccessibleMount
            ++ indexedReadOnlyMounts "tier" localExtraTierPaths;
          isolation = commonIsolation;
          policy.hardening = commonHardening;
        };
      })

      (lib.mkIf (domainCacheNames != []) (
        lib.mkMerge (map (slug: mkDomainCacheServices slug cfg.cache.domains.${slug}) domainCacheNames)
      ))

      (lib.mkIf cfg.fuseMount.enable {
        terrane-fuse =
          {
            enable = true;
            autoStart = true;
            activationAfter = [
              serviceEffects.terrane-accounts.outputs.resource
              serviceEffects.terrane-cached.outputs.resource
              dirEffects.terrane-fuse-mountpoint.outputs.resource
            ];
            lifecycle = {
              description = "Terrane read-only FUSE server";
              execution_model = "foreground";
              start_mode = "enqueue";
              environment_files = [];
              condition = [];
              pre_start = [];
              start = [
                (command "${package}/bin/terrane-fuse" (
                  [
                    "--index"
                    cfg.fuseMount.indexPath
                    "--mountpoint"
                    cfg.fuseMount.mountpoint
                    "--cache-socket"
                    "${cfg.ipcDir}/cache.sock"
                    "--mode"
                    cfg.fuseMount.mode
                    "--passthrough"
                  ]
                  ++ lib.optionals cfg.fuseMount.requireVerity ["--require-verity"]
                  ++ lib.optionals (cfg.fuseMount.leaseId != null) ["--lease" (toString cfg.fuseMount.leaseId)]
                ))
              ];
              post_start = [];
              stop = [];
              # Detach the FUSE mountpoint on stop using ambient `CAP_SYS_ADMIN`
              # so `pinned` mode (which drops capabilities immediately after mount)
              # leaves no dangling mount after `systemctl stop terrane-fuse.service`.
              post_stop = [
                (ignoreFailureCommand "${package}/bin/terrane-fuse" [
                  "--detach-mount"
                  cfg.fuseMount.mountpoint
                ])
              ];
              restart = "on-failure";
              restart_delay_millis = 2000;
              remain_after_exit = false;
              start_timeout_millis = 30000;
              stop_timeout_millis = 30000;
            };
            supervision = notifySupervision;
            resources = memoryMaxResources cfg.fuseMount.memoryMax;
            dependencies = {
              after = ["terrane-accounts.service" "terrane-cached.service"];
              requires = ["terrane-accounts.service"];
              binds_to = ["terrane-cached.service"];
              wanted_by = ["multi-user.target"];
            };
            identity = {
              principal = identityOps.principal.effects.terrane-fuse.outputs.name;
              primary_group = identityOps.group.effects.terrane-fuse.outputs.name;
              supplementary_groups = [identityOps.group.effects.terrane-cache.outputs.name];
              ephemeral = false;
              file_creation_mask = "0022";
            };
            isolation = fuseIsolation;
            policy.hardening = fuseHardening;
          }
          // lib.optionalAttrs (cfg.fuseMount.mode == "following") {
            reload = {
              strategy = "signal";
              commands = [];
              signal = "HUP";
              completion = "command-exit";
            };
          };
      })
    ];
  };
}
