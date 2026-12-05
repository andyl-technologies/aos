##! Terrane content-addressed tree store daemon suite composition.
##!
##! Disabled by default. When enabled, provisions five distinct system accounts
##! matching `Terrane.Programs` (`terraned`, `terrane-gc`, `terrane-cache`,
##! `terrane-seal`, `terrane-fuse`), renders `/etc/terrane/config.toml`, and
##! wires privilege-separated systemd services including root pre-start quota
##! and directory setup (`terrane-cached --setup-root`) and `BindsTo=` /
##! `PartOf=` coupling between `terrane-cached` and `terrane-seal`.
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

  isLowerHex64 = value: builtins.match "[0-9a-f]{64}" value != null;

  localStorePath = lib.removePrefix "file://" cfg.storeLocation;

  s3Rest = lib.removePrefix "s3://" cfg.storeLocation;
  s3Parts = lib.splitString "/" s3Rest;
  s3Bucket = builtins.head s3Parts;
  s3Prefix = lib.concatStringsSep "/" (builtins.tail s3Parts);

  gsRest = lib.removePrefix "gs://" cfg.storeLocation;
  gsBucket = builtins.head (lib.splitString "/" gsRest);

  storeLocationMatchesKind =
    if cfg.storeKind == "directory"
    then lib.hasPrefix "file:///" cfg.storeLocation && isCleanAbsolutePath localStorePath
    else if cfg.storeKind == "bucket"
    then
      (lib.hasPrefix "s3://" cfg.storeLocation && s3Bucket != "")
      || (lib.hasPrefix "gs://" cfg.storeLocation && gsBucket != "")
    else
      lib.hasPrefix "https://" cfg.storeLocation
      && builtins.stringLength (lib.removePrefix "https://" cfg.storeLocation) > 0;

  tlsPaired = (cfg.gateway.tlsCert == null) == (cfg.gateway.tlsKey == null);

  issuersToml =
    "["
    + lib.concatStringsSep ", " (map builtins.toJSON cfg.issuers)
    + "]";

  tlsLines = lib.optionalString (cfg.gateway.tlsCert != null) ''
    tlsCert = ${builtins.toJSON cfg.gateway.tlsCert}
    tlsKey = ${builtins.toJSON cfg.gateway.tlsKey}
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
  '';

  renderedConfig = ''
    issuers = ${issuersToml}
    ipcDir = ${builtins.toJSON cfg.ipcDir}

    [[tiers]]
    kind = ${builtins.toJSON cfg.storeKind}
    location = ${builtins.toJSON cfg.storeLocation}
    home = true
    ${cacheBlock}${gatewayBlock}
  '';

  commonHardening = {
    NoNewPrivileges = "yes";
    ProtectSystem = "strict";
    ProtectHome = "yes";
    PrivateTmp = "yes";
    LockPersonality = "yes";
    MemoryDenyWriteExecute = "yes";
    ProtectKernelTunables = "yes";
    ProtectKernelModules = "yes";
    ProtectControlGroups = "yes";
  };

  runtimeDirConfig = lib.optionalAttrs (cfg.ipcDir == "/run/terrane") {
    RuntimeDirectory = "terrane";
    RuntimeDirectoryMode = "3770";
    RuntimeDirectoryPreserve = "yes";
  };

  cacheDirConfig = lib.optionalAttrs (cfg.cache.directory == "/var/cache/terrane") {
    CacheDirectory = "terrane";
    CacheDirectoryMode = "0750";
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
    else
      "--s3-bucket ${lib.escapeShellArg s3Bucket}"
      + lib.optionalString (s3Prefix != "") " --s3-prefix ${lib.escapeShellArg s3Prefix}";

  tmpfilesLines =
    [
      "d ${cfg.ipcDir} 3770 terrane-cache terrane-cache - -"
    ]
    ++ lib.optionals (cfg.storeKind == "directory") [
      "d ${localStorePath} 0750 terraned terraned - -"
    ]
    ++ lib.optionals cfg.cache.enable [
      "d ${cfg.cache.directory} 0750 terrane-cache terrane-cache - -"
      "d ${cfg.cache.directory}/staging 2700 terrane-seal terrane-cache - -"
      "d ${cfg.cache.directory}/sealed 2750 terrane-seal terrane-cache - -"
      "d ${cfg.cache.directory}/pending 0700 terrane-seal terrane-cache - -"
      "d ${cfg.cache.directory}/chunks 0700 terrane-cache terrane-cache - -"
      "d ${cfg.cache.directory}/quarantine 0700 terrane-cache terrane-cache - -"
      "d ${cfg.cache.directory}/state 0700 terrane-cache terrane-cache - -"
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
    };

    collector = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable the `terrane-gc` garbage collector service.";
      };

      intervalSecs = lib.mkOption {
        type = lib.types.int;
        default = 300;
        description = "Sleep interval in seconds between `terrane-gc` collection cycles.";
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

      leaseId = lib.mkOption {
        type = lib.types.int;
        default = 1;
        description = "Host-cache lease identifier pinning sealed files opened by `terrane-fuse`.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isCleanAbsolutePath cfg.ipcDir;
        message = "aos.terrane.ipcDir must be a clean absolute path";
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
        assertion = !cfg.gateway.enable || cfg.gateway.address != "";
        message = "aos.terrane.gateway.address must not be empty when the gateway is enabled";
      }
      {
        assertion = tlsPaired;
        message = "aos.terrane.gateway.tlsCert and tlsKey must be configured together";
      }
      {
        assertion = cfg.gateway.tlsCert == null || isCleanAbsolutePath cfg.gateway.tlsCert;
        message = "aos.terrane.gateway.tlsCert must be a clean absolute path";
      }
      {
        assertion = cfg.gateway.tlsKey == null || isCleanAbsolutePath cfg.gateway.tlsKey;
        message = "aos.terrane.gateway.tlsKey must be a clean absolute path";
      }
      {
        assertion = cfg.gateway.maxPack > 0;
        message = "aos.terrane.gateway.maxPack must be positive";
      }
      {
        assertion = !cfg.collector.enable || cfg.collector.intervalSecs > 0;
        message = "aos.terrane.collector.intervalSecs must be positive";
      }
      {
        assertion =
          !cfg.collector.enable
          || cfg.storeKind == "directory"
          || (cfg.storeKind == "bucket" && lib.hasPrefix "s3://" cfg.storeLocation);
        message = "aos.terrane.collector requires storeKind = \"directory\" or an s3:// bucket storeLocation";
      }
      {
        assertion =
          !cfg.cache.enable
          || (
            isCleanAbsolutePath cfg.cache.directory
            && cfg.cache.limit > 0
            && cfg.cache.grace >= 0
            && cfg.cache.projectId > 0
          );
        message = "aos.terrane.cache requires a clean absolute directory, positive limit, non-negative grace, and positive projectId";
      }
      {
        assertion =
          !cfg.cache.enable
          || cfg.storeKind == "directory"
          || (cfg.storeKind == "bucket" && lib.hasPrefix "s3://" cfg.storeLocation);
        message = "aos.terrane.cache requires storeKind = \"directory\" or an s3:// bucket storeLocation";
      }
      {
        assertion = !cfg.fuseMount.enable || cfg.cache.enable;
        message = "aos.terrane.fuseMount.enable requires aos.terrane.cache.enable";
      }
      {
        assertion =
          !cfg.fuseMount.enable
          || (cfg.fuseMount.indexPath != null && isCleanAbsolutePath cfg.fuseMount.indexPath);
        message = "aos.terrane.fuseMount.indexPath must be a clean absolute path when fuseMount is enabled";
      }
      {
        assertion =
          !cfg.fuseMount.enable
          || (cfg.fuseMount.mountpoint != null && isCleanAbsolutePath cfg.fuseMount.mountpoint);
        message = "aos.terrane.fuseMount.mountpoint must be a clean absolute path when fuseMount is enabled";
      }
      {
        assertion = !cfg.fuseMount.enable || cfg.fuseMount.leaseId > 0;
        message = "aos.terrane.fuseMount.leaseId must be positive when fuseMount is enabled";
      }
    ];

    environment.systemPackages = [pkgs.terrane pkgs.composefs];

    environment.etc."terrane/config.toml".text = renderedConfig;
    environment.etc."tmpfiles.d/terrane.conf".text =
      lib.concatStringsSep "\n" tmpfilesLines + "\n";

    aos.users.groups = {
      terraned = {
        gid = 420;
        members = [];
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
    };

    aos.users.users = {
      terraned = {
        uid = 420;
        group = "terraned";
        home = "/";
        shell = "/sbin/nologin";
        description = "Terrane HTTP gateway daemon";
        extraGroups = [];
      };
      terrane-gc = {
        uid = 421;
        group = "terrane-gc";
        home = "/";
        shell = "/sbin/nologin";
        description = "Terrane garbage collector daemon";
        extraGroups = [];
      };
      terrane-cache = {
        uid = 422;
        group = "terrane-cache";
        home = "/";
        shell = "/sbin/nologin";
        description = "Terrane host cache daemon";
        extraGroups = [];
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
    };

    systemd.services = lib.mkMerge [
      (lib.mkIf cfg.gateway.enable {
        terraned = {
          description = "Terrane HTTP gateway and protocol surfaces";
          wantedBy = ["multi-user.target"];
          after = ["network-online.target"];
          serviceConfig =
            commonHardening
            // {
              Type = "simple";
              User = "terraned";
              Group = "terraned";
              RestrictAddressFamilies = ["AF_INET" "AF_INET6" "AF_UNIX"];
              Restart = "on-failure";
              RestartSec = 2;
            }
            // lib.optionalAttrs (cfg.storeKind == "directory") {
              ReadWritePaths = [localStorePath];
            };
          script = ''
            exec ${pkgs.terrane}/bin/terraned --config /etc/terrane/config.toml
          '';
        };
      })
      (lib.mkIf cfg.collector.enable {
        terrane-gc = {
          description = "Terrane two-mark garbage collector";
          wantedBy = ["multi-user.target"];
          after = ["network-online.target"];
          serviceConfig =
            commonHardening
            // {
              Type = "simple";
              User = "terrane-gc";
              Group = "terrane-gc";
              RestrictAddressFamilies = ["AF_INET" "AF_INET6" "AF_UNIX"];
              Restart = "on-failure";
              RestartSec = 5;
            }
            // lib.optionalAttrs (cfg.storeKind == "directory") {
              ReadWritePaths = [localStorePath];
            };
          script = ''
            exec ${pkgs.terrane}/bin/terrane-gc ${collectorArgs} --interval-secs ${toString cfg.collector.intervalSecs}
          '';
        };
      })
      (lib.mkIf cfg.cache.enable {
        terrane-cache-setup = {
          description = "Terrane host cache project-quota and directory layout initialization";
          wantedBy = ["multi-user.target"];
          after = ["local-fs.target"];
          before = ["terrane-seal.service" "terrane-cached.service"];
          serviceConfig =
            commonHardening
            // cacheDirConfig
            // {
              Type = "oneshot";
              RemainAfterExit = "yes";
              RestrictAddressFamilies = ["AF_UNIX"];
              ReadWritePaths = [cfg.cache.directory cfg.ipcDir];
              ExecStartPre = [
                setupIpcDirCommand
                setupRootCommand
              ];
              ExecStart = "${pkgs.coreutils}/bin/true";
            };
        };

        terrane-seal = {
          description = "Terrane network-less fs-verity file sealer";
          wantedBy = ["multi-user.target"];
          after = ["local-fs.target" "terrane-cache-setup.service"];
          requires = ["terrane-cache-setup.service"];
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
              # Mount the shared cache root as a single ReadWritePaths bind so
              # `linkat(staging -> sealed)` and `renameat(sealed -> pending)` stay
              # within one mount instead of failing with EXDEV; DAC ownership and
              # modes still isolate `chunks/`, `quarantine/`, and `state/`.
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
          after = ["local-fs.target" "terrane-cache-setup.service" "terrane-seal.service"];
          requires = ["terrane-cache-setup.service"];
          bindsTo = ["terrane-seal.service"];
          partOf = ["terrane-seal.service"];
          serviceConfig =
            commonHardening
            // runtimeDirConfig
            // {
              Type = "simple";
              User = "terrane-cache";
              Group = "terrane-cache";
              RestrictAddressFamilies = ["AF_UNIX" "AF_INET" "AF_INET6"];
              # Mount the shared cache root as a single ReadWritePaths bind so
              # `renameat(chunks -> quarantine)` stays within one mount instead
              # of failing with EXDEV; DAC ownership (`terrane-seal:terrane-cache`
              # `2700`/`2750`/`0700`) keeps `staging/`, `sealed/`, and `pending/`
              # non-writable to `terrane-cache`.
              ReadWritePaths = [
                cfg.cache.directory
                cfg.ipcDir
              ];
              Restart = "on-failure";
              RestartSec = 2;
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
              --reader-uid 424${lib.optionalString ((options.aos ? sandbox) && config.aos.sandbox.enable) " \\\n              --reader-uid 0"}
          '';
        };
      })
      (lib.mkIf cfg.fuseMount.enable {
        terrane-fuse = {
          description = "Terrane read-only FUSE server";
          wantedBy = ["multi-user.target"];
          after = ["terrane-cached.service"];
          bindsTo = ["terrane-cached.service"];
          serviceConfig =
            commonHardening
            // {
              Type = "simple";
              User = "terrane-fuse";
              Group = "terrane-fuse";
              SupplementaryGroups = ["terrane-cache"];
              PrivateNetwork = "yes";
              RestrictAddressFamilies = ["AF_UNIX"];
              DeviceAllow = ["/dev/fuse rw"];
              AmbientCapabilities = ["CAP_SYS_ADMIN"];
              CapabilityBoundingSet = ["CAP_SYS_ADMIN"];
              ReadWritePaths = [
                cfg.fuseMount.mountpoint
                cfg.ipcDir
              ];
              Restart = "on-failure";
              RestartSec = 2;
            };
          script = ''
            exec ${pkgs.terrane}/bin/terrane-fuse \
              --index ${lib.escapeShellArg cfg.fuseMount.indexPath} \
              --mountpoint ${lib.escapeShellArg cfg.fuseMount.mountpoint} \
              --cache-socket ${lib.escapeShellArg "${cfg.ipcDir}/cache.sock"} \
              --lease ${toString cfg.fuseMount.leaseId}
          '';
        };
      })
    ];
  };
}
