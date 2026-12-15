{
  pkgs,
  # A server system; each case extends it with one campaign configuration.
  # Image assembly accepts only source-path modules, so the inline case
  # configuration cannot be passed to mkSystem directly.
  baseSystem,
  attrPath ? "checks.crucible.phase9.gates.campaignServiceModuleContract",
}: let
  hasInfix = needle: haystack:
    builtins.replaceStrings [needle] [""] haystack != haystack;

  extend = campaignConfig:
    baseSystem.extendModules {
      modules = [{aos.crucible.campaign = campaignConfig;}];
    };

  evaluate = campaignConfig:
    builtins.tryEval (
      let
        evaluated = extend campaignConfig;
      in
        builtins.deepSeq evaluated.config.system.build.toplevel true
    );

  validTls = {
    tlsCert = "/etc/crucible/tls/server.crt";
    tlsKey = "/etc/crucible/tls/server.key";
    clientCa = "/etc/crucible/tls/client-ca.crt";
  };

  defaultEnabled = extend {enable = true;};
  defaultCfg = defaultEnabled.config.aos.crucible.campaign;
  defaultUser = defaultEnabled.config.aos.users.users.crucible-campaign;
  defaultGroup = defaultEnabled.config.aos.users.groups.crucible-campaign;
  defaultAccountsService = defaultEnabled.config.systemd.services.crucible-campaign-accounts;
  defaultService = defaultEnabled.config.systemd.services.crucible-campaign;
  defaultPolicy = defaultEnabled.config.environment.etc."crucible/campaign-policy.toml";
  defaultRuntimeEnv = defaultEnabled.config.environment.etc."crucible/campaign-runtime.env".text;
  defaultSysusers = defaultEnabled.config.environment.etc."sysusers.d/crucible-campaign.conf".text;
  defaultTmpfiles = defaultEnabled.config.environment.etc."tmpfiles.d/crucible-campaign.conf".text;

  tcpMtlsEnabled = extend (
    {
      enable = true;
      listenAddress = "127.0.0.1:18080";
      socketPath = "/run/crucible-campaign/service.sock";
      stateDirectory = "/var/lib/crucible-campaign";
    }
    // validTls
  );
  tcpMtlsService = tcpMtlsEnabled.config.systemd.services.crucible-campaign;

  tcpIpv6Enabled = evaluate (
    {
      enable = true;
      listenAddress = "[::1]:18080";
    }
    // validTls
  );

  guardedEnabled = extend {
    enable = true;
    isolation = "guarded";
    deploymentFile = "/etc/crucible/packaged-executor.toml";
  };
  guardedService = guardedEnabled.config.systemd.services.crucible-campaign;

  customOperatorsEnabled = extend {
    enable = true;
    operatorUids = [1000];
  };
  customOperatorsPolicy = customOperatorsEnabled.config.environment.etc."crucible/campaign-policy.toml".text;

  positiveChecks = [
    {
      name = "default-enabled-evaluates";
      ok = (evaluate {enable = true;}).success;
    }
    {
      name = "default-isolation-unprivileged";
      ok = defaultCfg.isolation == "unprivileged" && defaultCfg.deploymentFile == null;
    }
    {
      name = "default-unix-socket-only";
      ok =
        defaultCfg.listenAddress
        == null
        && !(hasInfix "--listen" defaultService.script)
        && !(hasInfix "--tls-cert" defaultService.script)
        && !(hasInfix "--tls-key" defaultService.script)
        && !(hasInfix "--client-ca" defaultService.script)
        && hasInfix "--campaign-socket" defaultService.script
        && hasInfix "--campaign-policy /etc/crucible/campaign-policy.toml" defaultService.script;
    }
    {
      name = "default-non-root-account-and-hardening";
      ok =
        defaultUser.uid
        == 430
        && defaultUser.uid != 0
        && defaultUser.group == "crucible-campaign"
        && defaultUser.home == "/"
        && defaultUser.shell == "/sbin/nologin"
        && defaultUser.extraGroups == []
        && defaultGroup.gid == 430
        && defaultGroup.gid != 0
        && defaultService.serviceConfig.User == "crucible-campaign"
        && defaultService.serviceConfig.Group == "crucible-campaign"
        && defaultService.serviceConfig.Delegate == true
        && defaultService.serviceConfig.DelegateSubgroup == "supervisor"
        && defaultService.serviceConfig.UMask == "0077"
        && defaultService.serviceConfig.NoNewPrivileges == true
        && defaultService.serviceConfig.PrivateTmp == true
        && defaultService.serviceConfig.ProtectSystem == "strict"
        && defaultService.serviceConfig.ProtectHome == true
        && defaultService.serviceConfig.ReadWritePaths
        == [
          "/var/lib/crucible-campaign"
          "/run/crucible-campaign"
        ]
        && defaultService.serviceConfig.Environment
        == [
          "CRUCIBLE_RUN_STATE_ROOT=/var/lib/crucible-campaign/run-state"
        ]
        && builtins.elem "crucible-campaign-accounts.service" defaultService.requires
        && builtins.elem "crucible-campaign.service" defaultAccountsService.before
        && hasInfix "systemd-sysusers" defaultAccountsService.script
        && hasInfix "systemd-tmpfiles --create" defaultAccountsService.script
        && hasInfix "u crucible-campaign 430:430" defaultSysusers
        && hasInfix "d /var/lib/crucible-campaign 0700 crucible-campaign crucible-campaign -" defaultTmpfiles
        && hasInfix "d /run/crucible-campaign 0750 crucible-campaign crucible-campaign -" defaultTmpfiles;
    }
    {
      name = "no-trusted-unauthenticated-bind-default";
      ok = !(hasInfix "--trusted-unauthenticated-bind" defaultService.script);
    }
    {
      name = "default-policy-no-root-binding";
      ok =
        defaultPolicy.mode
        == "0640"
        && defaultPolicy.uid == 430
        && defaultPolicy.gid == 430
        && !(hasInfix "user_id = 0" defaultPolicy.text)
        && !(hasInfix "group_id = 0" defaultPolicy.text)
        && hasInfix "user_id = 430" defaultPolicy.text
        && hasInfix "group_id = 430" defaultPolicy.text;
    }
    {
      name = "default-runtime-env-fields";
      ok =
        hasInfix "enabled=true" defaultRuntimeEnv
        && hasInfix "isolation=unprivileged" defaultRuntimeEnv
        && hasInfix "listen_address=\n" defaultRuntimeEnv;
    }
    {
      name = "tcp-mtls-enabled-evaluates-and-passes-flags";
      ok =
        (evaluate ({
            enable = true;
            listenAddress = "127.0.0.1:18080";
          }
          // validTls))
        .success
        && tcpIpv6Enabled.success
        && tcpMtlsService.serviceConfig.User == "crucible-campaign"
        && tcpMtlsService.serviceConfig.Group == "crucible-campaign"
        && hasInfix "--listen" tcpMtlsService.script
        && hasInfix "127.0.0.1:18080" tcpMtlsService.script
        && hasInfix "--tls-cert" tcpMtlsService.script
        && hasInfix "/etc/crucible/tls/server.crt" tcpMtlsService.script
        && hasInfix "--tls-key" tcpMtlsService.script
        && hasInfix "/etc/crucible/tls/server.key" tcpMtlsService.script
        && hasInfix "--client-ca" tcpMtlsService.script
        && hasInfix "/etc/crucible/tls/client-ca.crt" tcpMtlsService.script
        && !(hasInfix "--trusted-unauthenticated-bind" tcpMtlsService.script)
        && tcpMtlsEnabled.config.aos.crucible.campaign._runtimeIdentity != defaultCfg._runtimeIdentity;
    }
    {
      name = "guarded-mode-exports-deployment-env";
      ok =
        (evaluate {
          enable = true;
          isolation = "guarded";
          deploymentFile = "/etc/crucible/packaged-executor.toml";
        })
        .success
        && guardedService.serviceConfig.User == "crucible-campaign"
        && guardedService.serviceConfig.Group == "crucible-campaign"
        && builtins.elem "CRUCIBLE_CAMPAIGN_DEPLOYMENT=/etc/crucible/packaged-executor.toml" guardedService.serviceConfig.Environment
        && builtins.elem "CRUCIBLE_RUN_STATE_ROOT=/var/lib/crucible-campaign/run-state" guardedService.serviceConfig.Environment
        && !(hasInfix "--trusted-unauthenticated-bind" guardedService.script)
        && guardedEnabled.config.aos.crucible.campaign._runtimeIdentity != defaultCfg._runtimeIdentity;
    }
    {
      name = "custom-operator-uids-retains-service-uid-without-root";
      ok =
        (evaluate {
          enable = true;
          operatorUids = [1000];
        })
        .success
        && hasInfix "user_id = 430" customOperatorsPolicy
        && hasInfix "user_id = 1000" customOperatorsPolicy
        && !(hasInfix "user_id = 0" customOperatorsPolicy)
        && !(hasInfix "group_id = 0" customOperatorsPolicy);
    }
  ];

  invalidCases = [
    {
      name = "listen-without-tls";
      result = evaluate {
        enable = true;
        listenAddress = "127.0.0.1:18080";
      };
    }
    {
      name = "listen-missing-tls-cert";
      result = evaluate {
        enable = true;
        listenAddress = "127.0.0.1:18080";
        tlsKey = validTls.tlsKey;
        clientCa = validTls.clientCa;
      };
    }
    {
      name = "listen-missing-tls-key";
      result = evaluate {
        enable = true;
        listenAddress = "127.0.0.1:18080";
        tlsCert = validTls.tlsCert;
        clientCa = validTls.clientCa;
      };
    }
    {
      name = "listen-missing-client-ca";
      result = evaluate {
        enable = true;
        listenAddress = "127.0.0.1:18080";
        tlsCert = validTls.tlsCert;
        tlsKey = validTls.tlsKey;
      };
    }
    {
      name = "tls-without-listen";
      result = evaluate validTls;
    }
    {
      name = "tls-relative-path";
      result = evaluate (
        validTls
        // {
          listenAddress = "127.0.0.1:18080";
          tlsCert = "relative/server.crt";
        }
      );
    }
    {
      name = "tls-traversal-path";
      result = evaluate (
        validTls
        // {
          listenAddress = "127.0.0.1:18080";
          tlsKey = "/etc/crucible/../server.key";
        }
      );
    }
    {
      name = "tls-control-char";
      result = evaluate (
        validTls
        // {
          listenAddress = "127.0.0.1:18080";
          clientCa = "/etc/crucible/tls/client-ca.crt\nextra";
        }
      );
    }
    {
      name = "guarded-without-deployment-file";
      result = evaluate {
        enable = true;
        isolation = "guarded";
      };
    }
    {
      name = "guarded-relative-deployment-file";
      result = evaluate {
        isolation = "guarded";
        deploymentFile = "packaged-executor.toml";
      };
    }
    {
      name = "guarded-traversal-deployment-file";
      result = evaluate {
        isolation = "guarded";
        deploymentFile = "/etc/crucible/../packaged-executor.toml";
      };
    }
    {
      name = "guarded-control-char-deployment-file";
      result = evaluate {
        isolation = "guarded";
        deploymentFile = "/etc/crucible/packaged-executor.toml\nextra";
      };
    }
    {
      name = "unprivileged-with-deployment-file";
      result = evaluate {
        isolation = "unprivileged";
        deploymentFile = "/etc/crucible/packaged-executor.toml";
      };
    }
    {
      name = "listen-wildcard";
      result = evaluate (validTls // {listenAddress = "0.0.0.0:18080";});
    }
    {
      name = "listen-hostname";
      result = evaluate (validTls // {listenAddress = "localhost:18080";});
    }
    {
      name = "listen-port-zero";
      result = evaluate (validTls // {listenAddress = "127.0.0.1:0";});
    }
    {
      name = "listen-port-overflow";
      result = evaluate (validTls // {listenAddress = "127.0.0.1:65536";});
    }
    {
      name = "listen-control-char";
      result = evaluate (validTls // {listenAddress = "127.0.0.1:18080\nextra";});
    }
    {
      name = "socket-root";
      result = evaluate {socketPath = "/";};
    }
    {
      name = "socket-relative";
      result = evaluate {socketPath = "relative.sock";};
    }
    {
      name = "socket-traversal";
      result = evaluate {socketPath = "/run/crucible-campaign/../escape.sock";};
    }
    {
      name = "socket-tmp";
      result = evaluate {socketPath = "/tmp/crucible-campaign.sock";};
    }
    {
      name = "state-root";
      result = evaluate {stateDirectory = "/";};
    }
    {
      name = "state-relative";
      result = evaluate {stateDirectory = "relative";};
    }
    {
      name = "state-traversal";
      result = evaluate {stateDirectory = "/var/lib/crucible-campaign/../escape";};
    }
    {
      name = "state-tmp";
      result = evaluate {stateDirectory = "/tmp/crucible-campaign";};
    }
  ];

  failedPositive = builtins.filter (check: !check.ok) positiveChecks;
  acceptedInvalid = builtins.filter (case: case.result.success) invalidCases;
  failures =
    map (check: "positive:${check.name}") failedPositive
    ++ map (case: "accepted-invalid:${case.name}") acceptedInvalid;
in
  if failures != []
  then throw "Crucible campaign service contract failed: ${builtins.concatStringsSep ", " failures}"
  else
    pkgs.mkDerivation {
      pname = "crucible-phase9-campaign-service-module-contract";
      version = "0";
      src = null;
      phases = [
        {
          name = "record-contract";
          script = ''
            mkdir -p "$out"
            cat > "$out/result" <<RESULT
            PASS
            check=${attrPath}
            loopback_only=true
            runtime_values_control_free=true
            socket_path_service_owned=true
            state_directory_service_owned=true
            non_root_service_user=true
            no_trusted_unauthenticated_bind=true
            no_root_policy_binding=true
            RESULT
          '';
        }
      ];
    }
