##! Native AOS guest integration module for local sandboxes.
##!
##! Declares sandbox guest identities (`sandbox`, `nobody`, `nixbld1..32`),
##! configuration files (`/etc/nix/nix.conf`, `/etc/systemd/system.conf`,
##! `/etc/profile`, `/etc/bash.bashrc`, `/etc/nsswitch.conf`, `/etc/hosts`),
##! container-native systemd target/journald overrides, and bootstrap services
##! (`sandbox-setup`, `nix-daemon`, `aos-sandbox-config`) through the standard
##! AOS abilities/effects layer.
{
  config,
  lib,
  package,
  dependencies,
  ...
}: let
  cfg = config.aos.sandboxGuest;
  enabled = cfg.enable;

  identityOps = config.aos.abilities.identity.operations;
  nixbldNames = builtins.genList (index: "nixbld${toString (index + 1)}") cfg.nixBuildUsers;

  permissiveHardening = {
    allow_privilege_escalation = true;
    ambient_privileges = [];
    privilege_bounds.kind = "unrestricted";
    resource_control_delegation = false;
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

  unitFile = name: content: cfgFile "/etc/systemd/system/${name}" "0644" content;
in {
  options.aos.sandboxGuest = {
    enable = lib.mkOption {
      type = lib.types.bool;
      default = config.aos.initSystem.container or false;
      description = "Enable native AOS sandbox guest identities, configuration files, and services.";
    };

    nixBuildUsers = lib.mkOption {
      type = lib.types.ints.between 1 64;
      default = 32;
      description = "Number of nixbld build accounts provisioned inside the sandbox guest.";
    };
  };

  config = lib.mkIf enabled {
    # Multi-user guest accounts: `sandbox` (UID 1000) and `nobody` (UID 65534).
    # `root` is owned by `aos-host-policy` (`allocation = "existing"`).
    aos.users.groups = {
      sandbox = {
        gid = 1000;
        members = [];
      };
      nogroup = {
        gid = 65534;
        members = [];
      };
    };

    aos.users.users = {
      sandbox = {
        uid = 1000;
        group = "sandbox";
        home = "/home/sandbox";
        shell = "/bin/bash";
        description = "sandbox";
        extraGroups = [];
      };
      nobody = {
        uid = 65534;
        group = "nogroup";
        home = "/";
        shell = "/sbin/nologin";
        description = "nobody";
        extraGroups = [];
      };
    };

    # Provision the reserved `nixbld` pool directly through identity abilities
    # (matching `nix-daemon-config`), since `aos.users` reserves 30000..30064.
    aos.abilities.identity.operations = {
      group.effects.sandbox-nixbld = {
        lifetime = "persistent";
        input = {
          name = "nixbld";
          requested_id = 30000;
        };
      };
      principal.effects = builtins.listToAttrs (builtins.genList (index: let
          name = builtins.elemAt nixbldNames index;
        in {
          inherit name;
          value = {
            lifetime = "persistent";
            input = {
              inherit name;
              requested_id = 30001 + index;
              primary_group = identityOps.group.effects.sandbox-nixbld.outputs.name;
              home_directory = "/var/empty";
              description = "Nix build user ${toString (index + 1)}";
            };
          };
        })
        cfg.nixBuildUsers);
      membership.effects.sandbox-nixbld = {
        lifetime = "persistent";
        input = {
          mode = "replace";
          group = identityOps.group.effects.sandbox-nixbld.outputs.name;
          members = map (name: identityOps.principal.effects.${name}.outputs.name) nixbldNames;
        };
      };
    };

    # Guest configuration files and minimal container-native systemd target/journald
    # definitions, all reconciled in `phase = "installation"` before PID 1 execs.
    aos.abilities.configuration.operations.file.effects =
      {
        sandbox-nsswitch = cfgFile "/etc/nsswitch.conf" "0644" ''
          passwd: files
          group: files
          hosts: files dns
        '';

        sandbox-hosts = cfgFile "/etc/hosts" "0644" ''
          127.0.0.1 localhost
          ::1 localhost
        '';

        sandbox-bashrc = cfgFile "/etc/bash.bashrc" "0644" ''
          case $- in
            *i*) ;;
            *) return ;;
          esac
          _sbx_host="''${AOS_SANDBOX_NAME:-$(hostname 2>/dev/null || echo sandbox)}"
          PS1="\u@''${_sbx_host}:\w\$ "
          unset _sbx_host
        '';

        sandbox-nix-conf = cfgFile "/etc/nix/nix.conf" "0644" ''
          build-users-group = nixbld
          sandbox = true
          sandbox-fallback = false
          experimental-features = nix-command flakes
          trusted-users = root
          allowed-users = *
        '';

        sandbox-systemd-conf = cfgFile "/etc/systemd/system.conf" "0644" ''
          [Manager]
          DefaultEnvironment="AOS_RUNTIME=container" "PATH=/var/lib/profiles/per-user/root/current/bin:/var/lib/profiles/per-user/root/current/sbin:/run/host/profile/bin:/run/host/profile/sbin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
          DefaultTimeoutStartSec=30s
          DefaultTimeoutStopSec=15s
        '';

        sandbox-target-local-fs-pre = unitFile "local-fs-pre.target" ''
          [Unit]
          Description=Preparation for Local File Systems
          DefaultDependencies=no
        '';

        sandbox-target-local-fs = unitFile "local-fs.target" ''
          [Unit]
          Description=Local File Systems
          DefaultDependencies=no
          After=local-fs-pre.target
        '';

        sandbox-target-sysinit = unitFile "sysinit.target" ''
          [Unit]
          Description=System Initialization
          DefaultDependencies=no
          Requires=local-fs.target
          After=local-fs.target
          Wants=systemd-journald.service
        '';

        sandbox-target-sockets = unitFile "sockets.target" ''
          [Unit]
          Description=Socket Units
          DefaultDependencies=no
          Wants=systemd-journald.socket systemd-journald-dev-log.socket
        '';

        sandbox-target-basic = unitFile "basic.target" ''
          [Unit]
          Description=Basic System
          DefaultDependencies=no
          Requires=sysinit.target
          After=sysinit.target
          Wants=sockets.target
          After=sockets.target
        '';

        sandbox-target-multi-user = unitFile "multi-user.target" ''
          [Unit]
          Description=Multi-User System
          DefaultDependencies=no
          Requires=basic.target
          After=basic.target
          AllowIsolate=yes
        '';

        sandbox-target-shutdown = unitFile "shutdown.target" ''
          [Unit]
          Description=System Shutdown
          DefaultDependencies=no
        '';

        sandbox-target-umount = unitFile "umount.target" ''
          [Unit]
          Description=Unmount All Filesystems
          DefaultDependencies=no
        '';

        sandbox-target-final = unitFile "final.target" ''
          [Unit]
          Description=Final Step
          DefaultDependencies=no
          After=shutdown.target umount.target
        '';

        sandbox-service-poweroff = unitFile "systemd-poweroff.service" ''
          [Unit]
          Description=System Power Off
          DefaultDependencies=no
          Requires=shutdown.target umount.target final.target
          After=shutdown.target umount.target final.target
          SuccessAction=poweroff-force
        '';

        sandbox-target-poweroff = unitFile "poweroff.target" ''
          [Unit]
          Description=System Power Off
          DefaultDependencies=no
          Requires=systemd-poweroff.service
          After=systemd-poweroff.service
          AllowIsolate=yes
        '';

        sandbox-journald-socket = unitFile "systemd-journald.socket" ''
          [Unit]
          Description=Journal Sockets
          DefaultDependencies=no
          Before=sockets.target
          IgnoreOnIsolate=yes

          [Socket]
          ListenDatagram=/run/systemd/journal/socket
          ListenStream=/run/systemd/journal/stdout
          PassCredentials=yes
          PassSecurity=yes
          Service=systemd-journald.service
          SocketMode=0666
          DeferTrigger=yes
        '';

        sandbox-journald-dev-log-socket = unitFile "systemd-journald-dev-log.socket" ''
          [Unit]
          Description=Journal Socket (/dev/log)
          DefaultDependencies=no
          Before=sockets.target
          IgnoreOnIsolate=yes

          [Socket]
          ListenDatagram=/run/systemd/journal/dev-log
          PassCredentials=yes
          PassSecurity=yes
          Service=systemd-journald.service
          SocketMode=0666
          Symlinks=/dev/log
          DeferTrigger=yes
        '';

        sandbox-journald-service = unitFile "systemd-journald.service" ''
          [Unit]
          Description=Journal Service
          DefaultDependencies=no
          Requires=systemd-journald.socket
          After=systemd-journald.socket systemd-journald-dev-log.socket
          Before=sysinit.target
          IgnoreOnIsolate=yes

          [Service]
          ExecStart=${dependencies.systemd}/lib/systemd/systemd-journald
          FileDescriptorStoreMax=4224
          Type=notify-reload
          Restart=always
          RestartSec=0
          RuntimeDirectory=systemd/journal
          RuntimeDirectoryPreserve=yes
          Sockets=systemd-journald.socket systemd-journald-dev-log.socket
          StandardOutput=null
        '';
      }
      // lib.optionalAttrs (!(config.aos.login.profile.enable or false)) {
        sandbox-profile = cfgFile "/etc/profile" "0644" ''
          export AOS_RUNTIME="container"
          export SSL_CERT_FILE="/etc/ssl/certs/ca-certificates.crt"
          export NIX_SSL_CERT_FILE="/etc/ssl/certs/ca-certificates.crt"
          export PATH="/var/lib/profiles/per-user/root/current/bin:/var/lib/profiles/per-user/root/current/sbin:/run/host/profile/bin:/run/host/profile/sbin:/run/current-system/sw/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
          if [ -z "''${XDG_RUNTIME_DIR:-}" ]; then
            _uid="$(id -u 2>/dev/null || true)"
            if [ -n "$_uid" ] && [ -d "/run/user/$_uid" ]; then
              export XDG_RUNTIME_DIR="/run/user/$_uid"
            fi
            unset _uid
          fi
          if [ -d /etc/profile.d ]; then
            for _f in /etc/profile.d/*.sh; do
              [ -r "$_f" ] && . "$_f"
            done
            unset _f
          fi
          if [ -n "''${BASH_VERSION:-}" ]; then
            if [ -f /etc/bash.bashrc ]; then
              . /etc/bash.bashrc
            fi
            if [ -f "$HOME/.bashrc" ]; then
              . "$HOME/.bashrc"
            fi
          fi
        '';
      };

    # Bootstrap services managed by native AOS serviceManagement + systemdBootstrap.
    aos.services = {
      sandbox-setup = {
        enable = true;
        bootstrap = true;
        autoStart = true;
        lifecycle = {
          description = "Initialize sandbox guest user directories";
          execution_model = "oneshot";
          environment_files = [];
          condition = [];
          pre_start = [];
          start = [(command "${package}/libexec/aos-sandbox-guest/sandbox-setup" [])];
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
          implicit_dependencies = false;
          after = ["local-fs.target"];
          before = ["sysinit.target" "sockets.target"];
          wanted_by = ["sysinit.target"];
        };
        isolation = hostIsolation;
        policy.hardening = permissiveHardening;
      };

      nix-daemon = {
        enable = true;
        bootstrap = true;
        autoStart = false;
        lifecycle = {
          description = "Nix Daemon (in-sandbox)";
          execution_model = "foreground";
          environment_files = [];
          condition = [];
          pre_start = [];
          start = [(command "${package}/bin/aos-sandbox-nix-daemon" [])];
          post_start = [];
          stop = [];
          post_stop = [];
          restart = "on-failure";
          restart_delay_millis = 1000;
          remain_after_exit = false;
          start_timeout_millis = 90000;
          stop_timeout_millis = 30000;
        };
        environment = {
          variables = {
            NIX_REMOTE = "";
            PATH = "${dependencies.nix}/bin:/usr/bin:/bin";
          };
          search_path = [];
        };
        resources = {
          open_files = {
            kind = "maximum";
            value = 1048576;
          };
          tasks = {
            kind = "unbounded";
          };
        };
        socket_activation = {
          sockets = [
            {
              name = "daemon";
              manager_name = "nix-daemon";
              enabled = true;
              endpoints = [
                {
                  kind = "unix";
                  path = "/nix/var/nix/daemon-socket/socket";
                }
              ];
              mode = "0666";
              directory_mode = "0755";
              remove_on_stop = false;
              prerequisites = [];
            }
          ];
          service_dependencies = {
            after = ["daemon"];
            requires = ["daemon"];
          };
        };
        isolation = hostIsolation;
        policy.hardening =
          permissiveHardening
          // {
            isolation_domains = ["filesystem"];
          };
      };

      aos-sandbox-config = {
        enable = true;
        bootstrap = true;
        # Started by systemd via `multi-user.target.wants` after
        # `aos-container-startup.service` finishes; `autoStart = true` would
        # deadlock `aos-container-startup.service` waiting on itself.
        autoStart = false;
        lifecycle = {
          description = "Adopt host-layered AOS sandbox Nix configuration";
          execution_model = "oneshot";
          environment_files = [];
          condition = [];
          pre_start = [];
          start = [(command "${package}/libexec/aos-sandbox-guest/apply-host-config" [])];
          post_start = [];
          stop = [];
          post_stop = [];
          restart = "never";
          restart_delay_millis = 1000;
          remain_after_exit = true;
          start_timeout_millis = 300000;
          stop_timeout_millis = 30000;
        };
        conditions.all = [
          {
            kind = "path";
            predicate = "is-nonempty";
            path = "/run/host/config/modules";
            negated = false;
          }
        ];
        dependencies = {
          after = ["aos-container-startup.service" "dbus.service"];
          wants = ["aos-container-startup.service"];
          before = ["multi-user.target"];
          wanted_by = ["multi-user.target"];
        };
        environment = {
          variables = {
            AOS_RUNTIME = "container";
          };
          search_path = [];
        };
        isolation = hostIsolation;
        policy.hardening = permissiveHardening;
      };
    };
  };
}
