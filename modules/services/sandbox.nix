##! Host configuration for AOS local sandboxes (`aos-sandboxd`, policy, journald namespaces).
##!
##! Disabled by default. When enabled, installs the `aos-sandbox` CLI and daemon,
##! renders the root-owned `/etc/aos/sandbox/policy.json`, sets up the
##! `aos-sandbox` and `aos-audit` journald namespaces (with `aos-audit` restricted
##! to root `0600`), configures host kernel sysctls (`Confine.hostSysctls`), and
##! activates `aos-sandboxd.socket` under `aos-sandbox.slice`.
{
  config,
  lib,
  options,
  pkgs,
  ...
}: let
  cfg = config.aos.sandbox;

  subnetParts = lib.splitString "/" cfg.subnet;
  subnetOctets = map lib.toInt (lib.splitString "." (builtins.head subnetParts));
  gatewayIp = "${toString (builtins.elemAt subnetOctets 0)}.${toString (builtins.elemAt subnetOctets 1)}.${toString (builtins.elemAt subnetOctets 2)}.${toString ((builtins.elemAt subnetOctets 3) + 1)}";

  policyJson = builtins.toJSON {
    users = cfg.usersGid;
    admins = cfg.adminsGid;
    uidBase = cfg.uidBase;
    projectBase = cfg.projectBase;
    subnet = cfg.subnet;
    capacity = cfg.capacity;
    pool = cfg.pool;
    maxPerUser = cfg.maxPerUser;
    maxDisk = cfg.maxDisk;
    maxMemory = cfg.maxMemory;
    maxCpu = cfg.maxCpu;
    maxTasks = cfg.maxTasks;
    images = cfg.images;
    attachRoots = cfg.attachRoots;
    secretRoots = cfg.secretRoots;
    socketRoots = cfg.socketRoots;
    destinations = cfg.destinations;
    internet = cfg.internet;
    publishLow = cfg.publishLow;
    publishHigh = cfg.publishHigh;
    init = "${pkgs.aos-sandbox.passthru.initBinary}";
    terrane = {
      enabled = cfg.terrane.enable;
      store = cfg.terrane.storeLocation;
      ipcDir = cfg.terrane.ipcDir;
      domains = cfg.terrane.domains;
      issuers = cfg.terrane.issuers;
    };
  };

  helperPath = lib.concatStringsSep ":" (
    [
      "${pkgs.aos-sandbox}/libexec/aos-sandbox"
      "${pkgs.util-linux}/bin"
      "${pkgs.util-linux}/sbin"
      "${pkgs.xfsprogs}/bin"
      "${pkgs.xfsprogs}/sbin"
      "${pkgs.nftables}/sbin"
      "${pkgs.nftables}/bin"
      "${pkgs.conntrack-tools}/sbin"
      "${pkgs.conntrack-tools}/bin"
      "${pkgs.iproute2}/sbin"
      "${pkgs.iproute2}/bin"
      "${pkgs.kmod}/sbin"
      "${pkgs.coreutils}/bin"
      "${pkgs.nix}/bin"
      "${pkgs.systemd}/bin"
    ]
    ++ lib.optional cfg.terrane.enable "${pkgs.terrane}/bin"
  );

  gatewayScript = builtins.toFile "aos-sbx-gateway.sh" ''
    set -eu
    modprobe dummy || true
    modprobe nf_conntrack_netlink || true
    if ! ip link show aos-sbx0 >/dev/null 2>&1; then
      ip link add aos-sbx0 type dummy
    fi
    ip addr replace ${gatewayIp}/32 dev aos-sbx0
    ip link set aos-sbx0 up
  '';

  dnsmasqArgs =
    [
      "--keep-in-foreground"
      "--pid-file="
      "--bind-interfaces"
      "--listen-address=${gatewayIp}"
      "--port=53"
      "--no-hosts"
      "--no-dhcp-interface=*"
      "--conf-file=/dev/null"
    ]
    ++ lib.optional (!cfg.dnsUseHostResolv) "--no-resolv"
    ++ cfg.dnsmasqExtraArgs;

  hostNetworkPolicy = builtins.path {
    path = ./_sandbox-host-network-policy.nix;
    name = "aos-sandbox-host-network-policy.nix";
  };

  enabledSandboxes = lib.filterAttrs (_: sbx: sbx.enable) cfg.sandboxes;

  renderSandboxReconcileBlock = name: sbx: let
    inlineConfig = lib.optional (sbx.configuration != null) "${pkgs.writeTextFile {
      name = "aos-sandbox-${name}-configuration";
      text = sbx.configuration;
      destination = "/${name}.nix";
    }}/${name}.nix";
    allConfigFiles = (map toString sbx.configFiles) ++ inlineConfig;
    commonArgs =
      [
        "--image"
        sbx.image
        "--memory"
        (toString sbx.memory)
        "--cpu"
        (toString sbx.cpu)
        "--tasks"
        (toString sbx.tasks)
        "--disk"
        (toString sbx.disk)
        "--dns"
        (
          if sbx.dns
          then "on"
          else "off"
        )
        "--fuse"
        (
          if sbx.fuse
          then "on"
          else "off"
        )
        "--workdir"
        sbx.workdir
      ]
      ++ lib.concatMap (r: ["--root" (toString r)]) sbx.roots
      ++ lib.concatMap (rule: ["--allow" rule]) sbx.allow
      ++ lib.concatMap (pub: ["--publish" pub]) sbx.publish
      ++ lib.concatMap (k: ["--env" "${k}=${sbx.env.${k}}"]) (builtins.attrNames sbx.env)
      ++ lib.concatMap (k: ["--secret" "${k}=file:${sbx.secretFiles.${k}}"]) (builtins.attrNames sbx.secretFiles)
      ++ lib.concatMap (f: ["--config" (toString f)]) allConfigFiles;
    quotedArgs = lib.concatMapStringsSep " " lib.escapeShellArg commonArgs;
  in ''
    reconcile_sandbox ${lib.escapeShellArg name} ${
      if sbx.autoStart
      then "1"
      else "0"
    } ${quotedArgs}
  '';

  reconcileScript =
    if enabledSandboxes == {}
    then "/var/empty"
    else "${pkgs.writeTextFile {
      name = "aos-sandbox-reconcile";
      destination = "/aos-sandbox-reconcile.sh";
      executable = true;
      text = ''
        #!${pkgs.bash}/bin/bash
        set -euo pipefail

        sbx_bin="${pkgs.aos-sandbox}/bin/aos-sandbox"
        jq_bin="${pkgs.jq}/bin/jq"

        reconcile_sandbox() {
          local name="$1"
          local auto_start="$2"
          shift 2

          local existing_phase
          existing_phase="$("$sbx_bin" list --json | "$jq_bin" -r --arg name "$name" '.sandboxes[] | select(.name == $name and .owner == 0) | .phase' | "${pkgs.coreutils}/bin/head" -n 1 || true)"

          if [ -z "$existing_phase" ]; then
            "$sbx_bin" create "$name" "$@"
            existing_phase="stopped"
          elif [ "$existing_phase" = "stopped" ]; then
            "$sbx_bin" configure "$name" "$@"
          fi

          if [ "$auto_start" = "1" ] && [ "$existing_phase" != "running" ]; then
            "$sbx_bin" start "$name"
          fi
        }

        ${lib.concatStringsSep "\n" (lib.mapAttrsToList renderSandboxReconcileBlock enabledSandboxes)}
      '';
    }}/aos-sandbox-reconcile.sh";

  sandboxSubmodule = lib.types.submodule ({name, ...}: {
    options = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Whether to reconcile this declarative sandbox on host activation.";
      };

      autoStart = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Whether to start this sandbox automatically once reconciled.";
      };

      image = lib.mkOption {
        type = lib.types.str;
        default = "${pkgs.aos-sandbox-base-image}";
        defaultText = lib.literalExpression ''"''${pkgs.aos-sandbox-base-image}"'';
        description = "Approved base image store path for this sandbox.";
      };

      memory = lib.mkOption {
        type = lib.types.int;
        default = 536870912;
        description = "Memory limit in bytes (default 512 MiB).";
      };

      cpu = lib.mkOption {
        type = lib.types.int;
        default = 200;
        description = "CPU quota percentage (100 = 1 vCPU).";
      };

      tasks = lib.mkOption {
        type = lib.types.int;
        default = 256;
        description = "Maximum process/thread count inside the sandbox.";
      };

      disk = lib.mkOption {
        type = lib.types.int;
        default = 536870912;
        description = "XFS project disk quota in bytes (default 512 MiB).";
      };

      dns = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Whether the sandbox may query the host sandbox DNS stub resolver.";
      };

      fuse = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Whether to expose /dev/fuse inside the sandbox.";
      };

      allow = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Egress allow rules in `aos sandbox` syntax (`DEST[:PORT][/tcp|/udp]`).";
      };

      publish = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Published port rules (`[HOSTADDR:]HOSTPORT:SANDBOXPORT`).";
      };

      roots = lib.mkOption {
        type = lib.types.listOf (lib.types.either lib.types.package lib.types.str);
        default = [];
        description = "Additional Nix store roots mounted read-only into the sandbox store.";
      };

      workdir = lib.mkOption {
        type = lib.types.str;
        default = "/work";
        description = "Default working directory for commands executed in the sandbox.";
      };

      env = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = {};
        description = "Default environment variables passed into sandbox sessions.";
      };

      secretFiles = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = {};
        description = "Named host secret file paths injected into `/run/host/credentials/<name>` (and consumable by guest `aos.abilities.credential.operations.deliver` effects).";
      };

      configFiles = lib.mkOption {
        type = lib.types.listOf (lib.types.either lib.types.path lib.types.str);
        default = [];
        description = "Host Nix configuration module files layered into `/run/host/config` and activated via `apm config apply`.";
      };

      configuration = lib.mkOption {
        type = lib.types.nullOr lib.types.lines;
        default = null;
        description = "Optional inline AOS Nix module text layered into `/run/host/config` on boot.";
      };
    };
  });
in {
  options.aos.sandbox = {
    enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable the AOS local sandbox daemon, CLI, and host policy.";
    };

    usersGroup = lib.mkOption {
      type = lib.types.str;
      default = "aos-sandbox-users";
      description = "Group allowed to connect to aos-sandboxd and create sandboxes.";
    };

    usersGid = lib.mkOption {
      type = lib.types.int;
      default = 960;
      description = "Numeric GID for the sandbox users group.";
    };

    adminsGroup = lib.mkOption {
      type = lib.types.str;
      default = "aos-sandbox-admins";
      description = "Group granted sandbox administrator privileges.";
    };

    adminsGid = lib.mkOption {
      type = lib.types.int;
      default = 961;
      description = "Numeric GID for the sandbox administrators group.";
    };

    uidBase = lib.mkOption {
      type = lib.types.int;
      default = 1048576;
      description = "Base host UID for slot user-namespace ranges (>= 1048576).";
    };

    projectBase = lib.mkOption {
      type = lib.types.int;
      default = 100000;
      description = "Base XFS project ID for per-sandbox disk quotas.";
    };

    subnet = lib.mkOption {
      type = lib.types.str;
      default = "10.200.0.0/16";
      description = "Private IPv4 CIDR reserved for sandbox veth links.";
    };

    capacity = lib.mkOption {
      type = lib.types.int;
      default = 64;
      description = "Maximum number of live sandboxes on the host.";
    };

    pool = lib.mkOption {
      type = lib.types.int;
      default = 21474836480;
      description = "Total disk quota pool in bytes across all sandboxes (default 20 GiB).";
    };

    maxPerUser = lib.mkOption {
      type = lib.types.int;
      default = 16;
      description = "Maximum number of sandboxes one non-admin user may own.";
    };

    maxDisk = lib.mkOption {
      type = lib.types.int;
      default = 10737418240;
      description = "Maximum per-sandbox disk quota in bytes (default 10 GiB).";
    };

    maxMemory = lib.mkOption {
      type = lib.types.int;
      default = 8589934592;
      description = "Maximum per-sandbox memory limit in bytes (default 8 GiB).";
    };

    maxCpu = lib.mkOption {
      type = lib.types.int;
      default = 800;
      description = "Maximum per-sandbox CPU quota percent (100 = 1 vCPU).";
    };

    maxTasks = lib.mkOption {
      type = lib.types.int;
      default = 4096;
      description = "Maximum per-sandbox tasks ceiling.";
    };

    images = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = ["${pkgs.aos-sandbox-base-image}"];
      description = "Approved read-only base image directory store paths.";
    };

    attachRoots = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = ["~"];
      description = "Allowed host directory roots for sandbox attachments and cache seeds.";
    };

    secretRoots = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = ["~"];
      description = "Allowed host directory roots for file-backed sandbox secrets.";
    };

    socketRoots = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = ["~"];
      description = "Allowed host directory roots for forwarded Unix sockets.";
    };

    destinations = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = "Allowed external destination CIDRs for sandbox egress rules.";
    };

    internet = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Whether sandboxes may request general internet egress.";
    };

    publishLow = lib.mkOption {
      type = lib.types.int;
      default = 10000;
      description = "Lowest loopback port non-admin users may publish.";
    };

    publishHigh = lib.mkOption {
      type = lib.types.int;
      default = 29999;
      description = "Highest loopback port non-admin users may publish.";
    };

    sliceMemoryMax = lib.mkOption {
      type = lib.types.str;
      default = "80%";
      description = "MemoryMax applied to aos-sandbox.slice.";
    };

    sliceCpuQuota = lib.mkOption {
      type = lib.types.str;
      default = "800%";
      description = "CPUQuota applied to aos-sandbox.slice.";
    };

    dnsUseHostResolv = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Whether the sandbox DNS stub forwards upstream queries using the host resolver.";
    };

    dnsmasqExtraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = "Extra arguments passed to the sandbox gateway dnsmasq stub resolver.";
    };

    terrane = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = (options.aos ? terrane) && config.aos.terrane.enable;
        defaultText = lib.literalExpression "config.aos.terrane.enable";
        description = "Enable native Terrane tree attachments, workspace seeding, and sandbox exports. Automatically defaults to true when `aos.terrane.enable` is enabled.";
      };

      storeLocation = lib.mkOption {
        type = lib.types.str;
        default =
          if (options.aos ? terrane)
          then config.aos.terrane.storeLocation
          else "file:///var/lib/terrane/store";
        defaultText = lib.literalExpression "config.aos.terrane.storeLocation";
        description = "Home Terrane store URL used by `aos-sandboxd` and `aos-sbx-bind`.";
      };

      ipcDir = lib.mkOption {
        type = lib.types.str;
        default =
          if (options.aos ? terrane)
          then config.aos.terrane.ipcDir
          else "/run/terrane";
        defaultText = lib.literalExpression "config.aos.terrane.ipcDir";
        description = "Unix-domain socket directory for host Terrane cache and sealer daemons.";
      };

      domains = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = ["public"];
        description = "Disclosure domains sandboxes are permitted to read from and publish into (`public` or `private/<name>`).";
      };

      issuers = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default =
          if (options.aos ? terrane)
          then config.aos.terrane.issuers
          else [];
        defaultText = lib.literalExpression "config.aos.terrane.issuers";
        description = "Trusted 64-hex Ed25519 issuer public keys permitted to sign Terrane commits read by sandboxes.";
      };
    };

    sandboxes = lib.mkOption {
      type = lib.types.attrsOf sandboxSubmodule;
      default = {};
      description = "Declarative host-managed sandboxes reconciled on activation via `aos-sandbox-reconcile.service`.";
    };
  };

  config = lib.mkIf cfg.enable (lib.mkMerge [
    (lib.optionalAttrs (options.aos ? networkPolicy) {
      # `inet aos_sbx` enforces default-deny on `sbx*` interfaces across both
      # `input` (`host_in`) and `forward` (`from_sbx`/`to_sbx`), so the host
      # firewall defers `sbx*` input and packet forwarding to `inet aos_sbx`.
      aos.networkPolicy = {
        forwardPolicy = lib.mkDefault "accept";
        trustedInterfaces = ["lo" "sbx*"];
      };
    })
    (lib.optionalAttrs (options.aos ? activation) {
      # Replay the same host-firewall deferral inside native host activation.
      aos.activation.stages.host.configuration = [hostNetworkPolicy];
    })
    {
      assertions = [
        {
          assertion = cfg.uidBase >= 1048576;
          message = "aos.sandbox.uidBase must be >= 1048576 (HostPolicy.MIN_UID_BASE)";
        }
        {
          assertion = cfg.capacity >= 1;
          message = "aos.sandbox.capacity must be >= 1";
        }
        {
          assertion = cfg.publishLow >= 1024 && cfg.publishLow <= cfg.publishHigh && cfg.publishHigh <= 65535;
          message = "aos.sandbox.publishLow..publishHigh must lie within 1024..65535";
        }
        {
          assertion = !cfg.terrane.enable || (cfg.terrane.storeLocation != "" && builtins.length cfg.terrane.domains > 0);
          message = "aos.sandbox.terrane requires a non-empty storeLocation and at least one permitted disclosure domain";
        }
        {
          assertion = builtins.all (sbx: builtins.elem sbx.image cfg.images) (builtins.attrValues enabledSandboxes);
          message = "every declarative aos.sandbox.sandboxes.<name>.image must be listed in aos.sandbox.images";
        }
      ];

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

      aos.users.groups.${cfg.usersGroup} = {
        gid = lib.mkDefault cfg.usersGid;
      };
      aos.users.groups.${cfg.adminsGroup} = {
        gid = lib.mkDefault cfg.adminsGid;
        members = lib.mkIf (enabledSandboxes != {}) ["root"];
      };

      # Host sysctls required by `Confine.hostSysctls`. Write both the native
      # sysctl declarations and a systemd-sysctl drop-in so inline VM fixtures
      # apply them at boot before aos-sandboxd accepts requests.
      aos.kernel.sysctl = {
        "dev.tty.legacy_tiocsti" = lib.mkDefault "0";
        "kernel.unprivileged_bpf_disabled" = lib.mkDefault "1";
        "kernel.dmesg_restrict" = lib.mkDefault "1";
        "kernel.kptr_restrict" = lib.mkDefault "1";
        "kernel.yama.ptrace_scope" = lib.mkDefault "1";
        "net.ipv4.ip_forward" = "1";
      };

      environment.etc."sysctl.d/90-aos-sandbox.conf".text = ''
        dev.tty.legacy_tiocsti = 0
        kernel.unprivileged_bpf_disabled = 1
        kernel.dmesg_restrict = 1
        kernel.kptr_restrict = 1
        kernel.yama.ptrace_scope = 1
        net.ipv4.ip_forward = 1
      '';

      environment.etc."modules-load.d/aos-sandbox.conf".text = ''
        dummy
        nf_conntrack_netlink
      '';

      # Root-owned host policy file validated by aos-sandboxd on every request.
      environment.etc."aos/sandbox/policy.json" = {
        text = policyJson + "\n";
        mode = "0644";
      };

      # Dedicated journald namespaces: `aos-sandbox` for guest consoles and
      # `aos-audit` (root-only 0600 socket) for trusted daemon audit events.
      # Use `source = builtins.toFile ...` because Nix derivation names disallow `@`.
      environment.etc."systemd/journald@aos-sandbox.conf".source = builtins.toFile "journald-aos-sandbox.conf" ''
        [Journal]
        Storage=volatile
        RuntimeMaxUse=64M
        RateLimitIntervalSec=0
        RateLimitBurst=0
      '';

      environment.etc."systemd/journald@aos-audit.conf".source = builtins.toFile "journald-aos-audit.conf" ''
        [Journal]
        Storage=persistent
        SystemMaxUse=128M
        RateLimitIntervalSec=0
        RateLimitBurst=0
      '';

      environment.etc."systemd/system/systemd-journald@aos-audit.socket.d/override.conf".source = builtins.toFile "journald-aos-audit-socket-override.conf" ''
        [Unit]
        StopWhenUnneeded=no

        [Socket]
        SocketMode=0600
        SocketUser=0
        SocketGroup=0
      '';

      environment.etc."systemd/system/systemd-journald@aos-sandbox.socket.d/override.conf".source = builtins.toFile "journald-aos-sandbox-socket-override.conf" ''
        [Unit]
        StopWhenUnneeded=no
      '';

      systemd.slices."aos-sandbox" = {
        description = "Slice containing all AOS local sandboxes";
        sliceConfig = {
          MemoryMax = cfg.sliceMemoryMax;
          CPUQuota = cfg.sliceCpuQuota;
        };
      };

      systemd.services."aos-sbx-gateway" = {
        description = "AOS sandbox gateway interface and netfilter kernel modules";
        wantedBy = ["multi-user.target"];
        before = ["aos-sbx-dns.service" "aos-sandboxd.service"];
        environment = {
          PATH = helperPath;
        };
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.bash}/bin/bash ${gatewayScript}";
        };
      };

      systemd.services."aos-sbx-dns" = {
        description = "AOS sandbox gateway DNS stub resolver";
        wantedBy = ["multi-user.target"];
        after = ["aos-sbx-gateway.service"];
        requires = ["aos-sbx-gateway.service"];
        before = ["aos-sandboxd.service"];
        serviceConfig = {
          Type = "simple";
          Restart = "on-failure";
          RestartSec = 1;
          ExecStart = lib.concatStringsSep " " ([
              "${pkgs.dnsmasq}/bin/dnsmasq"
            ]
            ++ dnsmasqArgs);
        };
      };

      systemd.sockets."aos-sandboxd" = {
        description = "AOS local sandbox daemon control socket";
        wantedBy = ["sockets.target"];
        socketConfig = {
          ListenStream = "/run/aos-sandbox/daemon.sock";
          SocketUser = "root";
          SocketGroup = "root";
          SocketMode = "0666";
          DirectoryMode = "0755";
          RemoveOnStop = false;
        };
      };

      systemd.services."aos-sandboxd" = {
        description = "AOS local sandbox daemon";
        wantedBy = ["multi-user.target"];
        after =
          [
            "local-fs.target"
            "aos-sbx-gateway.service"
            "aos-sbx-dns.service"
            "systemd-journald@aos-audit.socket"
            "systemd-journald@aos-sandbox.socket"
          ]
          ++ lib.optionals cfg.terrane.enable [
            "terrane-cached.service"
            "terraned.service"
          ];
        wants = [
          "aos-sbx-gateway.service"
          "aos-sbx-dns.service"
          "systemd-journald@aos-audit.socket"
          "systemd-journald@aos-sandbox.socket"
        ];
        requires = [
          "aos-sandboxd.socket"
        ];
        environment = {
          AOS_SANDBOX_HELPER_PATH = helperPath;
          AOS_SANDBOX_NSPAWN = "${pkgs.systemd}/bin/systemd-nspawn";
          AOS_SANDBOX_SOCKET_PROXYD = "${pkgs.systemd}/lib/systemd/systemd-socket-proxyd";
          PATH = helperPath;
        };
        serviceConfig = {
          Type = "simple";
          Restart = "on-failure";
          RestartSec = 1;
          ExecStart = "${pkgs.aos-sandbox}/bin/aos-sandboxd";
        };
      };
    }
    (lib.mkIf (enabledSandboxes != {}) {
      systemd.services."aos-sandbox-reconcile" = {
        description = "Reconcile declarative AOS local sandboxes";
        wantedBy = ["multi-user.target"];
        after = [
          "local-fs.target"
          "aos-sandboxd.socket"
          "aos-sandboxd.service"
        ];
        requires = [
          "aos-sandboxd.socket"
          "aos-sandboxd.service"
        ];
        unitConfig = {
          ConditionPathIsDirectory = "/var/lib/aos-sandbox";
        };
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          TimeoutStartSec = "10min";
          ExecStart = "${pkgs.bash}/bin/bash ${reconcileScript}";
        };
      };
    })
  ]);
}
