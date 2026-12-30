##! Native AOS package module for `aos-sandbox`.
##!
##! Wires host sandbox groups, kernel modules, sysctls, policy & journald
##! configuration files, host firewall deferral, `aos-sbx-gateway`,
##! `aos-sbx-dns`, `aos-sandboxd`, and the native
##! `aos.abilities.sandbox.operations.ensure` ability for declarative sandboxes.
{
  config,
  lib,
  options,
  package,
  dependencies,
  ...
}: let
  cfg = config.aos.sandbox;
  enabledSandboxes = lib.filterAttrs (_: sbx: sbx.enable) cfg.sandboxes;

  subnetParts = lib.splitString "/" cfg.subnet;
  subnetOctets = map lib.toInt (lib.splitString "." (builtins.head subnetParts));
  gatewayIp = "${toString (builtins.elemAt subnetOctets 0)}.${toString (builtins.elemAt subnetOctets 1)}.${toString (builtins.elemAt subnetOctets 2)}.${toString ((builtins.elemAt subnetOctets 3) + 1)}";

  initStorePath = "${dependencies.aos-sbx-init}";

  policyJson = builtins.toJSON {
    users = cfg.usersGid;
    admins = cfg.adminsGid;
    uidBase = cfg.uidBase;
    projectBase = cfg.projectBase;
    subnet = cfg.subnet;
    capacity = cfg.capacity;
    pool = cfg.pool;
    maxPerUser = cfg.maxPerUser;
    rootExemptFromMaxPerUser = cfg.rootExemptFromMaxPerUser;
    allowKvm = cfg.allowKvm;
    maxDisk = cfg.maxDisk;
    maxMemory = cfg.maxMemory;
    maxCpu = cfg.maxCpu;
    maxTasks = cfg.maxTasks;
    bases = cfg.bases;
    hostRegistry = cfg.hostRegistry;
    attachRoots = cfg.attachRoots;
    secretRoots = cfg.secretRoots;
    socketRoots = cfg.socketRoots;
    destinations = cfg.destinations;
    internet = cfg.internet;
    publishLow = cfg.publishLow;
    publishHigh = cfg.publishHigh;
    init = initStorePath;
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
      "${package}/bin"
      "${package}/libexec/aos-sandbox"
      "${dependencies.util-linux}/bin"
      "${dependencies.util-linux}/sbin"
      "${dependencies.xfsprogs}/bin"
      "${dependencies.xfsprogs}/sbin"
      "${dependencies.nftables}/sbin"
      "${dependencies.nftables}/bin"
      "${dependencies.conntrack-tools}/sbin"
      "${dependencies.conntrack-tools}/bin"
      "${dependencies.iproute2}/sbin"
      "${dependencies.iproute2}/bin"
      "${dependencies.kmod}/sbin"
      "${dependencies.coreutils}/bin"
      "${dependencies.nix}/bin"
      "${dependencies.systemd}/bin"
    ]
    ++ lib.optional (cfg.terrane.enable && dependencies ? terrane) "${dependencies.terrane}/bin"
  );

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

  permissiveHardening = {
    allow_privilege_escalation = true;
    ambient_privileges = [];
    privilege_bounds.kind = "unrestricted";
    resource_control_delegation = true;
    resource_control_access = "host";
    device_access_scope = "shared";
    host_clock_mutation = true;
    host_name_mutation = true;
    operating_system_log_access = true;
    operating_system_extension_access = true;
    operating_system_tunable_access = true;
    lock_execution_personality = false;
    writable_executable_memory = true;
    remove_interprocess_communication = false;
    isolation_domains = [];
    isolation_domain_creation = "allowed";
    network_families = [];
    memory_pressure_adjustment = 0;
    permit_realtime = true;
    permit_elevated_file_identity = true;
    process_visibility = "all";
    operation_architectures = [];
    operation_allow = [];
    operation_deny = [];
    denied_operation_action = "kill-process";
    operation_profile = "privileged";
    isolated_identity_mapping = "none";
  };

  hostIsolation = {
    privilege = "privileged";
    filesystem = "host";
    home_access = "host";
    network = "host";
    process_visibility = "host";
    termination_scope = "all-processes";
    temporary_directory = "shared";
    devices = [];
    host_paths = [];
    permit_core_dumps = true;
  };

  command = path: arguments: {
    executable = {
      inherit path arguments;
    };
    ignore_failure = false;
  };

  cfgFile = path: mode: content: {
    input = {
      inherit path mode content;
    };
  };

  abilityProgram =
    package
    // {
      meta = (package.meta or {}) // {mainProgram = "aos-sandbox-ability-handler";};
    };

  identityOps = config.aos.abilities.identity.operations;
  fileEffects = config.aos.abilities.configuration.operations.file.effects;
  dirEffects = config.aos.abilities.filesystem.operations.directory.effects;
  kmodEffect = config.aos.abilities.kernelModules.operations.ensure.effects.aos-sandbox;
  serviceEffects = config.aos.abilities.serviceManagement.operations.realize.effects;

  netProxyNeedsHostNetwork = cfg.netProxy.connectAllowed || cfg.netProxy.mode != "cache-only";

  netProxyReapiGroup =
    if (options.aos ? terrane) && config.aos.terrane.enable
    then config.aos.terrane.gateway.reapiUnixGroup
    else "terrane-reapi";

  netProxyEgressConfig =
    if cfg.netProxy.mode == "cache-only"
    then {mode = "cache-only";}
    else if cfg.netProxy.mode == "mirror-by-hash"
    then {
      mode = "mirror-by-hash-only";
      mirrors = cfg.netProxy.mirrors;
      allowHttp = cfg.netProxy.allowHttp;
      allowIpv6 = cfg.netProxy.allowIpv6;
    }
    else {
      mode = "attenuated-network";
      mirrors = cfg.netProxy.mirrors;
      allowHttp = cfg.netProxy.allowHttp;
      allowIpv6 = cfg.netProxy.allowIpv6;
      allowTaintedExplicitCidr = cfg.netProxy.allowTaintedExplicitCidr;
    };

  netProxyConfigJson = builtins.toJSON (
    {
      fetchSocket = "/run/aos-net-proxy/fetch.sock";
      adminSocket = "/run/aos-net-proxy/admin.sock";
      cacheDir = "/var/lib/aos-net-proxy/cache";
      cacheMaxBytes = cfg.netProxy.cacheMaxBytes;
      maxFetchBytes = cfg.netProxy.maxFetchBytes;
      maxRedirects = cfg.netProxy.maxRedirects;
      allowedPeerUids = [0];
      extraCaBundle = cfg.netProxy.extraCaBundle;
      terraneReapiSocket = cfg.netProxy.terraneReapiSocket;
      sandboxSubnet = cfg.subnet;
      deniedCidrs = cfg.netProxy.deniedCidrs;
      deniedHostSuffixes = cfg.netProxy.deniedHostSuffixes;
      egress = netProxyEgressConfig;
    }
    // lib.optionalAttrs cfg.netProxy.connectAllowed {
      listenTcp = "${gatewayIp}:${toString cfg.netProxy.listenPort}";
    }
  );

  netProxyHardening = {
    allow_privilege_escalation = false;
    ambient_privileges = [];
    privilege_bounds = {
      kind = "restricted";
      privileges = [];
    };
    resource_control_delegation = false;
    resource_control_access = "read-only";
    device_access_scope = "private";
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
    network_families = ["ipv4"] ++ lib.optional cfg.netProxy.allowIpv6 "ipv6" ++ ["local"];
    memory_pressure_adjustment = 0;
    permit_realtime = false;
    permit_elevated_file_identity = false;
    process_visibility = "self";
    operation_architectures = [];
    operation_allow = [];
    operation_deny = [];
    denied_operation_action = "return-permission-denied";
    operation_profile = "system-service";
    isolated_identity_mapping = "none";
  };

  netProxyIsolation = {
    privilege = "unprivileged";
    filesystem = "read-only-system";
    home_access = "inaccessible";
    network =
      if netProxyNeedsHostNetwork
      then "host"
      else "private";
    process_visibility = "private";
    termination_scope = "all-processes";
    temporary_directory = "private";
    devices = [];
    host_paths = [];
    permit_core_dumps = false;
  };

  configModuleType = lib.types.submodule {
    options = {
      name = lib.mkOption {
        type = lib.types.str;
        description = "Host-layered Nix config module filename (`00-host-*.nix`).";
      };
      content = lib.mkOption {
        type = lib.types.str;
        description = "UTF-8 Nix config module source text.";
      };
    };
  };

  effectiveBaseFor = name: sbx:
    if sbx.base != ""
    then sbx.base
    else if cfg._resolvedSandboxBases ? ${name}
    then cfg._resolvedSandboxBases.${name}
    else if cfg.bases != []
    then builtins.head cfg.bases
    else "";

  resolveInlineModules = name: sbx:
    if sbx.configModules != []
    then sbx.configModules
    else if cfg._resolvedSandboxConfigModules ? ${name}
    then cfg._resolvedSandboxConfigModules.${name}
    else
      lib.optional (sbx.configuration != null) {
        name = "00-host-00-${name}.nix";
        content = sbx.configuration;
      };
in {
  imports = [./options.nix];

  config = lib.mkMerge [
    # Declare the native sandbox ensure ability contract whenever the package is present.
    {
      aos.abilities.sandbox.operations.ensure = {
        input.options = {
          name = lib.mkOption {
            type = lib.types.str;
            description = "Declarative sandbox name owned by root.";
          };
          base = lib.mkOption {
            type = lib.types.str;
            description = "Approved base root tree store path or Terrane reference.";
          };
          auto_start = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = "Whether the sandbox should be running after convergence.";
          };
          require_state_pool = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = "Fail convergence if the XFS sandbox state pool is absent.";
          };
          memory = lib.mkOption {
            type = lib.types.int;
            description = "Memory limit in bytes.";
          };
          cpu = lib.mkOption {
            type = lib.types.int;
            description = "CPU quota percentage.";
          };
          tasks = lib.mkOption {
            type = lib.types.int;
            description = "Maximum process/thread count.";
          };
          disk = lib.mkOption {
            type = lib.types.int;
            description = "XFS project disk quota in bytes.";
          };
          dns = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = "Allow sandbox gateway DNS access.";
          };
          fuse = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = "Expose /dev/fuse inside the sandbox.";
          };
          kvm = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = "Expose /dev/kvm inside the sandbox when host policy permits.";
          };
          allow = lib.mkOption {
            type = lib.types.listOf lib.types.str;
            default = [];
            description = "Egress allow rules.";
          };
          host_allowlist = lib.mkOption {
            type = lib.types.listOf lib.types.str;
            default = [];
            description = "Hostname allowlist patterns for `aos-net-proxy`.";
          };
          proxy_only = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = "Restrict external egress to `aos-net-proxy` by omitting direct `e_<ID>` forward rules.";
          };
          publish = lib.mkOption {
            type = lib.types.listOf lib.types.str;
            default = [];
            description = "Published port rules.";
          };
          roots = lib.mkOption {
            type = lib.types.listOf lib.types.str;
            default = [];
            description = "Extra Nix store roots mounted read-only.";
          };
          workdir = lib.mkOption {
            type = lib.types.str;
            default = "/work";
            description = "Default working directory.";
          };
          env = lib.mkOption {
            type = lib.types.attrsOf lib.types.str;
            default = {};
            description = "Default environment variables.";
          };
          secret_files = lib.mkOption {
            type = lib.types.attrsOf lib.types.str;
            default = {};
            description = "Host secret file paths injected into `/run/host/credentials`.";
          };
          config_modules = lib.mkOption {
            type = lib.types.listOf configModuleType;
            default = [];
            description = "Inline host-layered Nix config modules (total <= 64 KiB).";
          };
        };

        result.options = {
          sandboxId = lib.mkOption {
            type = lib.types.nullOr lib.types.int;
            description = "Numeric sandbox ID managed by `aos-sandboxd`, or null when unavailable.";
          };
          phase = lib.mkOption {
            type = lib.types.str;
            description = "Observed sandbox phase (`running`, `stopped`, `frozen`, or `unavailable`).";
          };
        };

        handler = {
          program = abilityProgram;
          phase = "startup";
        };
      };
    }

    (lib.mkIf cfg.enable (lib.mkMerge [
      (lib.optionalAttrs (options.aos ? networkPolicy) {
        # `inet aos_sbx` enforces default-deny on `sbx*` interfaces across both
        # `input` (`host_in`) and `forward` (`from_sbx`/`to_sbx`), so the host
        # firewall defers `sbx*` input and packet forwarding to `inet aos_sbx`.
        aos.networkPolicy = {
          forwardPolicy = lib.mkDefault "accept";
          trustedInterfaces = ["lo" "sbx*"];
        };
      })

      (lib.optionalAttrs (options ? nix-daemon && cfg.buildBroker.enable && cfg.buildBroker.retireHostNixDaemon) {
        nix-daemon.enable = lib.mkForce false;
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
            assertion = builtins.all (name: let
              base = effectiveBaseFor name enabledSandboxes.${name};
            in
              base != "" && builtins.elem base cfg.bases) (builtins.attrNames enabledSandboxes);
            message = "every declarative aos.sandbox.sandboxes.<name>.base must be non-empty and listed in aos.sandbox.bases";
          }
          {
            assertion =
              cfg.netProxy.terraneReapiSocket
              == null
              || builtins.dirOf cfg.netProxy.terraneReapiSocket != "/run";
            message = "aos.sandbox.netProxy.terraneReapiSocket must live in a dedicated subdirectory (e.g. /run/terraned/reapi/reapi.sock), not directly under /run, because mounting /run read-write defeats ProtectSystem=strict";
          }
          {
            assertion = !(cfg.netProxy.enable && cfg.netProxy.mode == "cache-only" && cfg.netProxy.connectAllowed);
            message = "aos.sandbox.netProxy.connectAllowed cannot be true when aos.sandbox.netProxy.mode = \"cache-only\"";
          }
          {
            assertion = !cfg.netProxy.enable || (cfg.netProxy.memoryMaxBytes > 0 && cfg.netProxy.openFiles > 0);
            message = "aos.sandbox.netProxy.memoryMaxBytes and openFiles must be positive";
          }
        ];

        # Native host identities for sandbox users, admins, and unprivileged `aos-net-proxy`.
        aos.abilities.identity.operations = {
          group.effects =
            {
              aos-sandbox-users = {
                lifetime = "persistent";
                input = {
                  name = cfg.usersGroup;
                  requested_id = cfg.usersGid;
                };
              };
              aos-sandbox-admins = {
                lifetime = "persistent";
                input = {
                  name = cfg.adminsGroup;
                  requested_id = cfg.adminsGid;
                };
              };
            }
            // lib.optionalAttrs cfg.netProxy.enable {
              aos-net-proxy = {
                lifetime = "persistent";
                input = {
                  name = cfg.netProxy.group;
                  requested_id = cfg.netProxy.gid;
                };
              };
            };
          principal.effects = lib.optionalAttrs cfg.netProxy.enable {
            aos-net-proxy = {
              lifetime = "persistent";
              input = {
                name = cfg.netProxy.user;
                requested_id = cfg.netProxy.uid;
                primary_group = identityOps.group.effects.aos-net-proxy.outputs.name;
                description = "AOS shared sandbox network trust boundary proxy";
                home_directory = "/var/lib/aos-net-proxy";
              };
            };
          };
          membership.effects = {
            aos-sandbox-admins-root = {
              lifetime = "persistent";
              input = {
                mode = "add";
                group = identityOps.group.effects.aos-sandbox-admins.outputs.name;
                members = ["root"];
              };
            };
          };
        };

        aos.abilities.filesystem.operations.directory.effects = lib.optionalAttrs cfg.netProxy.enable {
          aos-net-proxy-runtime.input = {
            path = "/run/aos-net-proxy";
            mode = "0750";
            owner = identityOps.principal.effects.aos-net-proxy.outputs.name;
            group = identityOps.group.effects.aos-net-proxy.outputs.name;
          };
          aos-net-proxy-state = {
            lifetime = "persistent";
            input = {
              path = "/var/lib/aos-net-proxy";
              mode = "0700";
              owner = identityOps.principal.effects.aos-net-proxy.outputs.name;
              group = identityOps.group.effects.aos-net-proxy.outputs.name;
            };
          };
        };

        # Native kernel module loading (`dummy`, `nf_conntrack_netlink`).
        aos.abilities.kernelModules.operations.ensure.effects.aos-sandbox.input = {
          modules = ["dummy" "nf_conntrack_netlink"];
          required = false;
        };

        # Host sysctls required by `Confine.hostSysctls` and `aos-net-proxy`
        # SO_MARK attribution (`net.ipv4.tcp_fwmark_accept`), merged into the
        # shared `aos.kernel.sysctl` effect.
        aos.kernel.sysctl = {
          "dev.tty.legacy_tiocsti" = lib.mkDefault "0";
          "kernel.unprivileged_bpf_disabled" = lib.mkDefault "1";
          "kernel.dmesg_restrict" = lib.mkDefault "1";
          "kernel.kptr_restrict" = lib.mkDefault "1";
          "kernel.yama.ptrace_scope" = lib.mkDefault "1";
          "net.ipv4.ip_forward" = "1";
          "net.ipv4.tcp_fwmark_accept" = "1";
        };

        # Host policy JSON, net-proxy config, journald namespaces, and sandbox slice via native file effects.
        aos.abilities.configuration.operations.file.effects =
          {
            aos-sandbox-policy = cfgFile "/etc/aos/sandbox/policy.json" "0644" (policyJson + "\n");

            aos-sandbox-journald = cfgFile "/etc/systemd/journald@aos-sandbox.conf" "0644" ''
              [Journal]
              Storage=volatile
              RuntimeMaxUse=64M
              RateLimitIntervalSec=0
              RateLimitBurst=0
            '';

            aos-sandbox-journald-audit = cfgFile "/etc/systemd/journald@aos-audit.conf" "0644" ''
              [Journal]
              Storage=persistent
              SystemMaxUse=128M
              RateLimitIntervalSec=0
              RateLimitBurst=0
            '';

            aos-sandbox-journald-audit-socket = cfgFile "/etc/systemd/system/systemd-journald@aos-audit.socket.d/override.conf" "0644" ''
              [Unit]
              StopWhenUnneeded=no

              [Socket]
              SocketMode=0600
              SocketUser=0
              SocketGroup=0
            '';

            aos-sandbox-journald-sandbox-socket = cfgFile "/etc/systemd/system/systemd-journald@aos-sandbox.socket.d/override.conf" "0644" ''
              [Unit]
              StopWhenUnneeded=no
            '';

            aos-sandbox-slice =
              (cfgFile "/etc/systemd/system/aos-sandbox.slice" "0644" ''
                [Unit]
                Description=Slice containing all AOS local sandboxes

                [Slice]
                MemoryMax=${cfg.sliceMemoryMax}
                CPUQuota=${cfg.sliceCpuQuota}
              '')
              // {lifetime = "persistent";};
          }
          // lib.optionalAttrs cfg.netProxy.enable {
            aos-net-proxy-config = cfgFile "/etc/aos/sandbox/net-proxy.json" "0644" (netProxyConfigJson + "\n");
          };

        # Native host services: gateway interface, gateway DNS stub, and `aos-sandboxd`.
        aos.services = {
          aos-sbx-gateway = {
            enable = true;
            autoStart = true;
            activationAfter = [kmodEffect.outputs.loaded];
            lifecycle = {
              description = "AOS sandbox gateway interface and netfilter kernel modules";
              execution_model = "oneshot";
              environment_files = [];
              condition = [];
              pre_start = [];
              start = [(command "${package}/libexec/aos-sandbox/aos-sbx-gateway" [gatewayIp])];
              post_start = [];
              stop = [];
              post_stop = [];
              restart = "never";
              restart_delay_millis = 1000;
              remain_after_exit = true;
              start_timeout_millis = 30000;
              stop_timeout_millis = 15000;
            };
            dependencies = {
              before = ["aos-sbx-dns.service" "aos-sandboxd.service"];
              wanted_by = ["multi-user.target"];
            };
            environment = {
              variables = {
                PATH = helperPath;
              };
              search_path = [];
            };
            isolation = hostIsolation;
            policy.hardening = permissiveHardening;
          };

          aos-sbx-dns = {
            enable = true;
            autoStart = true;
            activationAfter = [serviceEffects.aos-sbx-gateway.outputs.resource];
            lifecycle = {
              description = "AOS sandbox gateway DNS stub resolver";
              execution_model = "foreground";
              environment_files = [];
              condition = [];
              pre_start = [];
              start = [(command "${dependencies.dnsmasq}/bin/dnsmasq" dnsmasqArgs)];
              post_start = [];
              stop = [];
              post_stop = [];
              restart = "on-failure";
              restart_delay_millis = 1000;
              remain_after_exit = false;
              start_timeout_millis = 30000;
              stop_timeout_millis = 15000;
            };
            dependencies = {
              after = ["aos-sbx-gateway.service"];
              requires = ["aos-sbx-gateway.service"];
              before = ["aos-sandboxd.service"];
              wanted_by = ["multi-user.target"];
            };
            isolation = hostIsolation;
            policy.hardening = permissiveHardening;
          };

          aos-net-proxy = lib.mkIf cfg.netProxy.enable {
            enable = true;
            autoStart = true;
            activationInputs = [
              fileEffects.aos-net-proxy-config.outputs.resource
            ];
            activationAfter = [
              serviceEffects.aos-sbx-gateway.outputs.resource
              identityOps.principal.effects.aos-net-proxy.outputs.name
              identityOps.group.effects.aos-net-proxy.outputs.name
              dirEffects.aos-net-proxy-runtime.outputs.resource
              dirEffects.aos-net-proxy-state.outputs.resource
            ];
            lifecycle = {
              description = "AOS shared sandbox SO_MARK CONNECT and content-addressed fetch proxy";
              execution_model = "foreground";
              environment_files = [];
              condition = [];
              pre_start = [];
              start = [
                (command "${package}/bin/aos-net-proxy" [
                  "--config"
                  "/etc/aos/sandbox/net-proxy.json"
                ])
              ];
              post_start = [];
              stop = [];
              post_stop = [];
              restart = "on-failure";
              restart_delay_millis = 1000;
              remain_after_exit = false;
              start_timeout_millis = 30000;
              stop_timeout_millis = 15000;
            };
            dependencies = {
              after =
                ["aos-sbx-gateway.service"]
                ++ lib.optionals (cfg.terrane.enable && cfg.netProxy.terraneReapiSocket != null) [
                  "terrane-accounts.service"
                  "terraned.service"
                ];
              requires = ["aos-sbx-gateway.service"];
              before = ["aos-sandboxd.service"];
              wanted_by = ["multi-user.target"];
            };
            storage.mounts =
              [
                {
                  name = "runtime";
                  source = dirEffects.aos-net-proxy-runtime.outputs.path;
                  access = "read-write";
                }
                {
                  name = "state";
                  source = dirEffects.aos-net-proxy-state.outputs.path;
                  access = "read-write";
                }
              ]
              ++ lib.optional (cfg.netProxy.terraneReapiSocket != null) {
                name = "terrane-reapi";
                source = builtins.dirOf cfg.netProxy.terraneReapiSocket;
                access = "read-write";
              };
            identity = {
              principal = identityOps.principal.effects.aos-net-proxy.outputs.name;
              primary_group = identityOps.group.effects.aos-net-proxy.outputs.name;
              supplementary_groups =
                lib.optional (cfg.terrane.enable && cfg.netProxy.terraneReapiSocket != null) netProxyReapiGroup;
              ephemeral = false;
              file_creation_mask = "0027";
            };
            resources = {
              memory_max_bytes = {
                kind = "maximum";
                value = cfg.netProxy.memoryMaxBytes;
              };
              open_files = {
                kind = "maximum";
                value = cfg.netProxy.openFiles;
              };
            };
            isolation = netProxyIsolation;
            policy.hardening = netProxyHardening;
          };

          aos-sandboxd = {
            enable = true;
            autoStart = true;
            activationInputs = [
              fileEffects.aos-sandbox-policy.outputs.resource
              fileEffects.aos-sandbox-slice.outputs.resource
            ];
            activationAfter =
              [
                serviceEffects.aos-sbx-gateway.outputs.resource
                serviceEffects.aos-sbx-dns.outputs.resource
                identityOps.group.effects.aos-sandbox-users.outputs.name
                identityOps.group.effects.aos-sandbox-admins.outputs.name
              ]
              ++ lib.optional cfg.netProxy.enable serviceEffects.aos-net-proxy.outputs.resource;
            lifecycle = {
              description = "AOS local sandbox daemon";
              execution_model = "foreground";
              environment_files = [];
              condition = [];
              pre_start = [];
              start = [(command "${package}/bin/aos-sandboxd" [])];
              post_start = [];
              stop = [];
              post_stop = [];
              restart = "on-failure";
              restart_delay_millis = 1000;
              remain_after_exit = false;
              start_timeout_millis = 30000;
              stop_timeout_millis = 30000;
            };
            dependencies = {
              after =
                [
                  "local-fs.target"
                  "aos-sbx-gateway.service"
                  "aos-sbx-dns.service"
                  "systemd-journald@aos-audit.socket"
                  "systemd-journald@aos-sandbox.socket"
                ]
                ++ lib.optional cfg.netProxy.enable "aos-net-proxy.service"
                ++ lib.optionals cfg.terrane.enable [
                  "terrane-cached.service"
                  "terraned.service"
                ];
              wants =
                [
                  "aos-sbx-gateway.service"
                  "aos-sbx-dns.service"
                  "systemd-journald@aos-audit.socket"
                  "systemd-journald@aos-sandbox.socket"
                ]
                ++ lib.optional cfg.netProxy.enable "aos-net-proxy.service";
              wanted_by = ["multi-user.target"];
            };
            socket_activation = {
              sockets = [
                {
                  name = "control";
                  manager_name = "aos-sandboxd";
                  enabled = true;
                  endpoints = [
                    {
                      kind = "unix";
                      path = "/run/aos-sandbox/daemon.sock";
                    }
                  ];
                  mode = "0666";
                  directory_mode = "0755";
                  remove_on_stop = false;
                  prerequisites = [];
                }
              ];
              service_dependencies = {
                after = ["control"];
                requires = ["control"];
              };
            };
            environment = {
              variables =
                {
                  AOS_SANDBOX_HELPER_PATH = helperPath;
                  AOS_SANDBOX_NSPAWN = "${dependencies.systemd}/bin/systemd-nspawn";
                  AOS_SANDBOX_SOCKET_PROXYD = "${dependencies.systemd}/lib/systemd/systemd-socket-proxyd";
                  PATH = helperPath;
                }
                // lib.optionalAttrs (cfg.buildBroker.walDir != null) {
                  AOS_BUILD_BROKER_WAL_DIR = cfg.buildBroker.walDir;
                }
                // lib.optionalAttrs (cfg.buildBroker.reapiSocketPath != null) {
                  AOS_TERRANE_REAPI_SOCKET = cfg.buildBroker.reapiSocketPath;
                }
                // lib.optionalAttrs (cfg.buildBroker.substituterUrls != []) {
                  AOS_BUILD_BROKER_SUBSTITUTER_URLS = lib.concatStringsSep "," cfg.buildBroker.substituterUrls;
                }
                // lib.optionalAttrs cfg.buildBroker.allowOnDemandSubstitute {
                  AOS_BUILD_BROKER_ALLOW_ON_DEMAND_SUBSTITUTE = "1";
                }
                // lib.optionalAttrs (cfg.buildBroker.nixUploadUrl != null) {
                  AOS_BUILD_BROKER_NIX_UPLOAD_URL = cfg.buildBroker.nixUploadUrl;
                }
                // lib.optionalAttrs cfg.buildBroker.readOnlyUpstream {
                  AOS_BUILD_BROKER_READ_ONLY_UPSTREAM = "1";
                }
                // lib.optionalAttrs (cfg.buildBroker.trustedPublicKeys != []) {
                  AOS_BUILD_BROKER_TRUSTED_PUBLIC_KEYS = lib.concatStringsSep "," cfg.buildBroker.trustedPublicKeys;
                }
                // lib.optionalAttrs cfg.netProxy.enable (
                  {
                    AOS_NET_PROXY_ADMIN_SOCKET = "/run/aos-net-proxy/admin.sock";
                    AOS_NET_PROXY_FETCH_SOCKET = "/run/aos-net-proxy/fetch.sock";
                    AOS_NET_PROXY_CONNECT_ENABLED =
                      if cfg.netProxy.connectAllowed
                      then "1"
                      else "0";
                    AOS_NET_PROXY_REQUIRE_SNI_MATCH =
                      if cfg.netProxy.requireSniMatch
                      then "1"
                      else "0";
                    AOS_NET_PROXY_ALLOW_FOD_NETWORK =
                      if cfg.netProxy.allowFodNetwork
                      then "1"
                      else "0";
                    AOS_NET_PROXY_ALLOW_TAINTED_EXPLICIT_CIDR =
                      if cfg.netProxy.allowTaintedExplicitCidr
                      then "1"
                      else "0";
                  }
                  // lib.optionalAttrs cfg.netProxy.connectAllowed {
                    AOS_NET_PROXY_PORT = toString cfg.netProxy.listenPort;
                  }
                );
              search_path = [];
            };
            isolation = hostIsolation;
            policy.hardening = permissiveHardening;
          };

          aos-build-broker = lib.mkIf cfg.buildBroker.enable {
            enable = true;
            autoStart = true;
            activationAfter =
              [
                serviceEffects.aos-sandboxd.outputs.resource
                identityOps.group.effects.aos-sandbox-users.outputs.name
              ]
              ++ lib.optional cfg.netProxy.enable serviceEffects.aos-net-proxy.outputs.resource;
            lifecycle = {
              description = "AOS unified Nix and REAPI v2 sandbox build broker";
              execution_model = "foreground";
              environment_files = [];
              condition = [];
              pre_start = [];
              start = [
                (command "${package}/bin/aos-build-broker" (
                  [
                    "--socket"
                    cfg.buildBroker.socketPath
                    "--mode"
                    "both"
                    "--domain"
                    cfg.buildBroker.domain
                    "--daemon-socket"
                    "/run/aos-sandbox/daemon.sock"
                    "--worker-memory-bytes"
                    (toString cfg.buildBroker.workerMemoryBytes)
                    "--worker-disk-bytes"
                    (toString cfg.buildBroker.workerDiskBytes)
                    "--worker-cpu-percent"
                    (toString cfg.buildBroker.workerCpuPercent)
                    "--worker-tasks"
                    (toString cfg.buildBroker.workerTasks)
                    "--max-active-builds"
                    (toString cfg.buildBroker.maxActiveBuilds)
                    "--max-promote-bytes"
                    (toString cfg.buildBroker.maxPromoteBytes)
                    "--max-add-to-store-bytes"
                    (toString cfg.buildBroker.maxAddToStoreBytes)
                    "--socket-group"
                    (
                      if cfg.buildBroker.socketGroup != null
                      then cfg.buildBroker.socketGroup
                      else cfg.usersGroup
                    )
                    "--socket-mode"
                    cfg.buildBroker.socketMode
                  ]
                  ++ lib.optionals (cfg.buildBroker.reapiListenSocketPath != null) [
                    "--reapi-listen-socket"
                    cfg.buildBroker.reapiListenSocketPath
                  ]
                  ++ lib.optionals (cfg.bases != []) [
                    "--base-image"
                    (builtins.head cfg.bases)
                  ]
                  ++ lib.optionals (cfg.buildBroker.closureManifest != null) [
                    "--closure-manifest"
                    cfg.buildBroker.closureManifest
                  ]
                  ++ lib.optionals (cfg.buildBroker.parentStoreStage != null) [
                    "--parent-store-stage"
                    cfg.buildBroker.parentStoreStage
                  ]
                  ++ lib.optionals (cfg.buildBroker.reapiSocketPath != null) [
                    "--reapi-socket"
                    cfg.buildBroker.reapiSocketPath
                  ]
                  ++ lib.optionals (cfg.buildBroker.walDir != null) [
                    "--wal-dir"
                    cfg.buildBroker.walDir
                  ]
                  ++ lib.optionals (cfg.buildBroker.networkPolicyPath != null) [
                    "--network-policy"
                    cfg.buildBroker.networkPolicyPath
                  ]
                  ++ lib.concatMap (url: ["--substituter-url" url]) cfg.buildBroker.substituterUrls
                  ++ lib.optional cfg.buildBroker.allowOnDemandSubstitute "--allow-on-demand-substitute"
                  ++ lib.optional cfg.buildBroker.readOnlyUpstream "--read-only-upstream"
                  ++ lib.optionals (cfg.buildBroker.nixUploadUrl != null) [
                    "--nix-upload-url"
                    cfg.buildBroker.nixUploadUrl
                  ]
                  ++ lib.concatMap (key: ["--trusted-public-key" key]) cfg.buildBroker.trustedPublicKeys
                  ++ lib.optionals cfg.netProxy.enable [
                    "--fetch-proxy-socket"
                    "/run/aos-net-proxy/fetch.sock"
                  ]
                  ++ lib.optional (cfg.netProxy.enable && cfg.netProxy.allowFodNetwork) "--allow-fod-network"
                  ++ lib.optional (cfg.netProxy.enable && cfg.netProxy.allowTaintedExplicitCidr) "--allow-tainted-explicit-cidr"
                ))
              ];
              post_start = [];
              stop = [];
              post_stop = [];
              restart = "on-failure";
              restart_delay_millis = 1000;
              remain_after_exit = false;
              start_timeout_millis = 30000;
              stop_timeout_millis = 30000;
            };
            dependencies = {
              after =
                ["aos-sandboxd.service"]
                ++ lib.optional cfg.netProxy.enable "aos-net-proxy.service"
                ++ lib.optionals cfg.terrane.enable ["terraned.service"];
              wants =
                ["aos-sandboxd.service"]
                ++ lib.optional cfg.netProxy.enable "aos-net-proxy.service";
              wanted_by = ["multi-user.target"];
            };
            environment = {
              variables = {
                AOS_SANDBOX_SOCKET = "/run/aos-sandbox/daemon.sock";
                PATH = helperPath;
              };
              search_path = [];
            };
            isolation = hostIsolation;
            policy.hardening = permissiveHardening;
          };
        };

        # One native sandbox ability effect per enabled declarative sandbox.
        aos.abilities.sandbox.operations.ensure.effects =
          lib.mapAttrs (name: sbx: {
            timeoutMs = 300000;
            after = [
              serviceEffects.aos-sandboxd.outputs.resource
              fileEffects.aos-sandbox-policy.outputs.resource
              identityOps.membership.effects.aos-sandbox-admins-root.outputs.resource
            ];
            input = {
              inherit name;
              base = effectiveBaseFor name sbx;
              auto_start = sbx.autoStart;
              require_state_pool = sbx.requireStatePool;
              memory = sbx.memory;
              cpu = sbx.cpu;
              tasks = sbx.tasks;
              disk = sbx.disk;
              dns = sbx.dns;
              fuse = sbx.fuse;
              kvm = sbx.kvm;
              allow = sbx.allow;
              host_allowlist = sbx.hostAllowlist;
              proxy_only = sbx.proxyOnly;
              publish = sbx.publish;
              roots = map builtins.toString sbx.roots;
              workdir = sbx.workdir;
              env = sbx.env;
              secret_files = sbx.secretFiles;
              config_modules = resolveInlineModules name sbx;
            };
          })
          enabledSandboxes;
      }
    ]))
  ];
}
