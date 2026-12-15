##! Production Crucible campaign service composition.
##!
##! Disabled by default. When enabled, provisions a dedicated non-root
##! `crucible-campaign` system account (UID/GID 430), renders an exact-owner
##! local authorization policy, and exposes the packaged campaign service over
##! its owner-only Unix socket with optional loopback mutual-TLS TCP binding.
##! Both disabled and enabled systems publish a non-secret immutable runtime
##! identity so release gates can bind observations to the evaluated system.
{
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.aos.crucible.campaign;

  serviceUid = 430;
  serviceGid = 430;
  socketDir = builtins.dirOf cfg.socketPath;
  runStateRoot = "${cfg.stateDirectory}/run-state";

  hasNoControlCharacters = value: builtins.match "[^[:cntrl:]]*" value != null;

  isCleanAbsolutePath = path:
    lib.hasPrefix "/" path
    && path != "/"
    && builtins.match "/[^/]+(/[^/]+)*" path != null
    && !(lib.hasInfix "/./" path)
    && !(lib.hasInfix "/../" path)
    && !(lib.hasSuffix "/." path)
    && !(lib.hasSuffix "/.." path)
    && hasNoControlCharacters path;

  listenPrefix =
    if cfg.listenAddress == null
    then ""
    else if lib.hasPrefix "127.0.0.1:" cfg.listenAddress
    then "127.0.0.1:"
    else if lib.hasPrefix "[::1]:" cfg.listenAddress
    then "[::1]:"
    else "";

  listenPortText =
    if cfg.listenAddress == null
    then ""
    else
      builtins.substring
      (builtins.stringLength listenPrefix)
      (builtins.stringLength cfg.listenAddress)
      cfg.listenAddress;

  listenPortMatch = builtins.match "[1-9][0-9]{0,4}" listenPortText;

  listenPort =
    if listenPrefix != "" && listenPortMatch != null
    then builtins.fromJSON listenPortText
    else 0;

  tlsPaths = [
    cfg.tlsCert
    cfg.tlsKey
    cfg.clientCa
  ];

  configuredStrings =
    [
      cfg.socketPath
      cfg.stateDirectory
    ]
    ++ lib.optionals (cfg.listenAddress != null) [cfg.listenAddress]
    ++ lib.optionals (cfg.tlsCert != null) [cfg.tlsCert]
    ++ lib.optionals (cfg.tlsKey != null) [cfg.tlsKey]
    ++ lib.optionals (cfg.clientCa != null) [cfg.clientCa]
    ++ lib.optionals (cfg.deploymentFile != null) [cfg.deploymentFile];

  socketPathIsOwned =
    builtins.match
    "/run/crucible-campaign/[A-Za-z0-9][A-Za-z0-9._-]*"
    cfg.socketPath
    != null;

  stateDirectoryIsOwned =
    builtins.match
    "/var/lib/crucible-campaign(/[A-Za-z0-9][A-Za-z0-9._-]*)*"
    cfg.stateDirectory
    != null;

  runtimeIdentity = builtins.hashString "sha256" (builtins.toJSON {
    schema = "aos.crucible.campaign-runtime.v1";
    inherit (cfg) enable isolation listenAddress socketPath stateDirectory;
  });

  # Always retain the dedicated service account binding so the policy's
  # `operator` grants remain reachable even if `operatorUids` is overridden.
  policyUids = lib.unique ([serviceUid] ++ cfg.operatorUids);

  renderPolicyBinding = uid: ''
    [[bindings]]
    user_id = ${toString uid}
    group_id = ${toString serviceGid}
    principal = "operator"
  '';

  policyText = ''
    schema = "crucible.campaign-local-policy"
    version = 1

    ${lib.concatStringsSep "\n" (map renderPolicyBinding policyUids)}
    [[grants]]
    principal = "operator"
    operation = "list-campaigns"
    campaign = "*"

    [[grants]]
    principal = "operator"
    operation = "get-campaign"
    campaign = "*"

    [[grants]]
    principal = "operator"
    operation = "create-campaign"
    campaign = "*"

    [[grants]]
    principal = "operator"
    operation = "attach-campaign-runtime"
    campaign = "*"
  '';

  sysusersLines = [
    "g crucible-campaign ${toString serviceGid}"
    ''u crucible-campaign ${toString serviceUid}:${toString serviceGid} "Crucible campaign service" / /sbin/nologin''
  ];

  tmpfilesLines = [
    "d ${cfg.stateDirectory} 0700 crucible-campaign crucible-campaign -"
    "d ${socketDir} 0750 crucible-campaign crucible-campaign -"
  ];

  hasCompleteTls =
    cfg.listenAddress
    != null
    && cfg.tlsCert != null
    && cfg.tlsKey != null
    && cfg.clientCa != null;

  serviceEnvironment =
    lib.optionals (cfg.isolation == "guarded" && cfg.deploymentFile != null) [
      "CRUCIBLE_CAMPAIGN_DEPLOYMENT=${cfg.deploymentFile}"
    ]
    ++ [
      "CRUCIBLE_RUN_STATE_ROOT=${runStateRoot}"
    ];

  serveScript =
    "exec ${pkgs.crucible}/bin/crucible serve \\\n"
    + lib.optionalString hasCompleteTls (
      "  --listen ${lib.escapeShellArg cfg.listenAddress} \\\n"
      + "  --tls-cert ${lib.escapeShellArg cfg.tlsCert} \\\n"
      + "  --tls-key ${lib.escapeShellArg cfg.tlsKey} \\\n"
      + "  --client-ca ${lib.escapeShellArg cfg.clientCa} \\\n"
    )
    + "  --campaign-socket ${lib.escapeShellArg cfg.socketPath} \\\n"
    + "  --campaign-state ${lib.escapeShellArg cfg.stateDirectory} \\\n"
    + "  --campaign-policy /etc/crucible/campaign-policy.toml \\\n"
    + "  --campaign-socket-mode 600\n";
in {
  # `aos.services` is the native service registry, where every enabled entry
  # must declare a native lifecycle. This module renders its own systemd units,
  # so its options live outside that registry.
  options.aos.crucible.campaign = {
    enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable the packaged local Crucible campaign service.";
    };

    isolation = lib.mkOption {
      type = lib.types.enum ["unprivileged" "guarded"];
      default = "unprivileged";
      description = "Execution isolation profile for the Crucible campaign service.";
    };

    listenAddress = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional loopback TCP API address for the Crucible daemon (Unix socket only when null).";
    };

    tlsCert = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Clean absolute path to the server TLS certificate (required when listenAddress is set).";
    };

    tlsKey = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Clean absolute path to the server TLS private key (required when listenAddress is set).";
    };

    clientCa = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Clean absolute path to the mutual-TLS client CA bundle (required when listenAddress is set).";
    };

    socketPath = lib.mkOption {
      type = lib.types.str;
      default = "/run/crucible-campaign/service.sock";
      description = "Owner-only Unix socket for the local campaign service.";
    };

    stateDirectory = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/crucible-campaign";
      description = "Durable local campaign object and reference store.";
    };

    deploymentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Clean absolute path to the packaged executor deployment TOML (required when isolation = \"guarded\").";
    };

    operatorUids = lib.mkOption {
      type = lib.types.listOf lib.types.ints.unsigned;
      default = [serviceUid];
      description = "Unix user IDs authorized as local campaign operators alongside the dedicated service account.";
    };

    _runtimeIdentity = lib.mkOption {
      type = lib.types.str;
      default = runtimeIdentity;
      internal = true;
      readOnly = true;
      description = "Evaluated identity of the campaign runtime configuration.";
    };
  };

  config = lib.mkMerge [
    {
      assertions = [
        {
          assertion = cfg.listenAddress == null || (listenPort > 0 && listenPort <= 65535);
          message = "aos.crucible.campaign.listenAddress must be null or a numeric loopback address with a valid nonzero TCP port";
        }
        {
          assertion = cfg.listenAddress == null || builtins.all (path: path != null && isCleanAbsolutePath path) tlsPaths;
          message = "aos.crucible.campaign.listenAddress requires non-null normalized absolute tlsCert, tlsKey, and clientCa paths without control characters";
        }
        {
          assertion = cfg.listenAddress != null || builtins.all (path: path == null) tlsPaths;
          message = "aos.crucible.campaign tlsCert, tlsKey, and clientCa must be null when listenAddress is null";
        }
        {
          assertion = cfg.isolation != "guarded" || (cfg.deploymentFile != null && isCleanAbsolutePath cfg.deploymentFile);
          message = "aos.crucible.campaign.isolation = \"guarded\" requires a normalized absolute deploymentFile path without control characters";
        }
        {
          assertion = cfg.isolation != "unprivileged" || cfg.deploymentFile == null;
          message = "aos.crucible.campaign.deploymentFile must be null when isolation = \"unprivileged\"";
        }
        {
          assertion = builtins.all hasNoControlCharacters configuredStrings;
          message = "Crucible campaign runtime values must not contain control characters";
        }
        {
          assertion = socketPathIsOwned;
          message = "aos.crucible.campaign.socketPath must be a normalized file below /run/crucible-campaign";
        }
        {
          assertion = stateDirectoryIsOwned;
          message = "aos.crucible.campaign.stateDirectory must be a normalized path at or below /var/lib/crucible-campaign";
        }
        {
          assertion = builtins.all (uid: uid <= 4294967295) cfg.operatorUids;
          message = "aos.crucible.campaign.operatorUids entries must be valid 32-bit unsigned user IDs";
        }
      ];

      environment.etc."crucible/campaign-runtime.env".text = ''
        schema=aos.crucible.campaign-runtime.v1
        enabled=${
          if cfg.enable
          then "true"
          else "false"
        }
        isolation=${cfg.isolation}
        identity=${runtimeIdentity}
        listen_address=${
          if cfg.listenAddress == null
          then ""
          else cfg.listenAddress
        }
        socket_path=${cfg.socketPath}
        state_directory=${cfg.stateDirectory}
      '';
    }
    (lib.mkIf cfg.enable {
      environment.systemPackages = [pkgs.crucible];

      # `crucible_daemon::campaign_bootstrap::load_policy` rejects symlinks and
      # requires an exact-owner regular file with no group/other write bits.
      # An octal `mode` materializes a read-only composefs regular file owned
      # by the dedicated non-root `crucible-campaign` account.
      environment.etc."crucible/campaign-policy.toml" = {
        mode = "0640";
        uid = serviceUid;
        gid = serviceGid;
        text = policyText;
      };

      environment.etc."sysusers.d/crucible-campaign.conf".text =
        lib.concatStringsSep "\n" sysusersLines + "\n";
      environment.etc."tmpfiles.d/crucible-campaign.conf".text =
        lib.concatStringsSep "\n" tmpfilesLines + "\n";

      aos.users.groups.crucible-campaign = {
        gid = serviceGid;
        members = [];
      };

      aos.users.users.crucible-campaign = {
        uid = serviceUid;
        group = "crucible-campaign";
        home = "/";
        shell = "/sbin/nologin";
        description = "Crucible campaign service";
        extraGroups = [];
      };

      systemd.services = {
        crucible-campaign-accounts = {
          description = "Crucible campaign system account and tmpfiles initialization";
          wantedBy = ["multi-user.target"];
          after = ["local-fs.target"];
          before = ["crucible-campaign.service"];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = "yes";
          };
          script = ''
            set -eu
            ${pkgs.systemd}/bin/systemd-sysusers /etc/sysusers.d/crucible-campaign.conf
            ${pkgs.systemd}/bin/systemd-tmpfiles --create /etc/tmpfiles.d/crucible-campaign.conf
          '';
        };

        crucible-campaign = {
          description = "Crucible campaign and lifecycle service";
          wantedBy = ["multi-user.target"];
          after =
            [
              "local-fs.target"
              "systemd-tmpfiles-setup.service"
              "crucible-campaign-accounts.service"
            ]
            ++ lib.optionals (cfg.listenAddress != null) ["network.target"];
          requires = ["crucible-campaign-accounts.service"];
          serviceConfig =
            {
              Type = "simple";
              Restart = "on-failure";
              RestartSec = 1;
              User = "crucible-campaign";
              Group = "crucible-campaign";
              Delegate = true;
              DelegateSubgroup = "supervisor";
              UMask = "0077";
              NoNewPrivileges = true;
              PrivateTmp = true;
              ProtectSystem = "strict";
              ProtectHome = true;
              ReadWritePaths = [
                cfg.stateDirectory
                socketDir
              ];
              Environment = serviceEnvironment;
            }
            // (
              if cfg.isolation == "guarded"
              then {
                # Opt-in guarded isolation needs only the minimal capabilities for
                # child UID/GID separation, workspace ownership, and ext4 project quotas.
                AmbientCapabilities = [
                  "CAP_SETUID"
                  "CAP_SETGID"
                  "CAP_CHOWN"
                  "CAP_SYS_ADMIN"
                ];
                CapabilityBoundingSet = [
                  "CAP_SETUID"
                  "CAP_SETGID"
                  "CAP_CHOWN"
                  "CAP_SYS_ADMIN"
                ];
              }
              else {
                CapabilityBoundingSet = "";
              }
            );
          preStart = ''
            ${pkgs.coreutils}/bin/mkdir -p ${lib.escapeShellArg runStateRoot}
            ${pkgs.coreutils}/bin/rm -f ${lib.escapeShellArg cfg.socketPath}
          '';
          script = serveScript;
        };
      };
    })
  ];
}
