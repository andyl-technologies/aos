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
  pkgs,
  ...
}: let
  cfg = config.aos.sandbox;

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
  };

  helperPath = lib.concatStringsSep ":" [
    "${pkgs.aos-sandbox}/libexec/aos-sandbox"
    "${pkgs.util-linux}/bin"
    "${pkgs.xfsprogs}/bin"
    "${pkgs.nftables}/bin"
    "${pkgs.conntrack-tools}/bin"
    "${pkgs.iproute2}/bin"
    "${pkgs.coreutils}/bin"
    "${pkgs.nix}/bin"
    "${pkgs.systemd}/bin"
  ];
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
      description = "Approved EROFS base image store paths.";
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
  };

  config = lib.mkIf cfg.enable {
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
    ];

    environment.systemPackages = [
      pkgs.aos-sandbox
      pkgs.conntrack-tools
      pkgs.erofs-utils
      pkgs.iproute2
      pkgs.nftables
      pkgs.xfsprogs
    ];

    aos.users.groups.${cfg.usersGroup} = {
      gid = lib.mkDefault cfg.usersGid;
    };
    aos.users.groups.${cfg.adminsGroup} = {
      gid = lib.mkDefault cfg.adminsGid;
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

    environment.etc."systemd/system/systemd-journald@aos-audit.socket.d/override.conf".source =
      builtins.toFile "journald-aos-audit-socket-override.conf" ''
        [Unit]
        StopWhenUnneeded=no

        [Socket]
        SocketMode=0600
        SocketUser=0
        SocketGroup=0
      '';

    environment.etc."systemd/system/systemd-journald@aos-sandbox.socket.d/override.conf".source =
      builtins.toFile "journald-aos-sandbox-socket-override.conf" ''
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
      after = [
        "local-fs.target"
        "systemd-journald@aos-audit.socket"
        "systemd-journald@aos-sandbox.socket"
      ];
      wants = [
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
        AOS_SANDBOX_NIX_PROXY_USER = "nobody";
        PATH = helperPath;
      };
      serviceConfig = {
        Type = "simple";
        Restart = "on-failure";
        RestartSec = 1;
        ExecStart = "${pkgs.aos-sandbox}/bin/aos-sandboxd";
      };
    };
  };
}
