##! Verifies full attribute parity between `pkgs/tools/_aos-sandbox/options.nix`
##! and the host-policy compatibility shim `modules/services/sandbox.nix`, and
##! checks that non-default `buildBroker`, `netProxy`, host policy, and
##! declarative sandbox settings survive host-stage evaluation without reverting
##! to defaults.
let
  lib = import ../../lib {system = "x86_64-linux";};

  mkFixturePkg = name: {
    type = "derivation";
    inherit name;
    pname = name;
    outPath = import ./_fixture-payload.nix name;
  };

  package = mkFixturePkg "aos-sandbox";
  basePkg = mkFixturePkg "aos-sandbox-base";
  initPkg = mkFixturePkg "aos-sbx-init";

  fakePkgs = {
    aos-sandbox = package;
    aos-sandbox-base = basePkg;
    conntrack-tools = mkFixturePkg "conntrack-tools";
    dnsmasq = mkFixturePkg "dnsmasq";
    iproute2 = mkFixturePkg "iproute2";
    kmod = mkFixturePkg "kmod";
    nftables = mkFixturePkg "nftables";
    terrane = mkFixturePkg "terrane";
    xfsprogs = mkFixturePkg "xfsprogs";
    mkSandboxBase = {name, ...}: mkFixturePkg name;
  };

  sorted = builtins.sort builtins.lessThan;

  # Evaluate the pure option declarations directly to derive the authoritative
  # key sets for top-level, nested sections, and declarative sandbox specs.
  declaredEval = lib.evalModules {
    inherit lib;
    modules = [
      ../../pkgs/tools/_aos-sandbox/options.nix
      {
        aos.sandbox.sandboxes.sample = {};
      }
    ];
  };

  declaredSandboxOpts = declaredEval.options.aos.sandbox;
  declaredTopKeys = sorted (builtins.attrNames declaredSandboxOpts);
  declaredTerraneKeys = sorted (builtins.attrNames declaredSandboxOpts.terrane);
  declaredBuildBrokerKeys = sorted (builtins.attrNames declaredSandboxOpts.buildBroker);
  declaredNetProxyKeys = sorted (builtins.attrNames declaredSandboxOpts.netProxy);
  declaredSandboxSpecKeys = sorted (builtins.attrNames declaredEval.config.aos.sandbox.sandboxes.sample);

  # Host-build-only sandbox inputs resolved before host-stage JSON handoff into
  # `_resolvedSandboxBases` and `configModules`.
  hostBuildOnlySandboxKeys = [
    "configFiles"
    "configuration"
    "modules"
    "packages"
  ];
  expectedRetainedSandboxSpecKeys = sorted (
    builtins.filter (k: !(builtins.elem k hostBuildOnlySandboxKeys)) declaredSandboxSpecKeys
  );

  shimEval = lib.evalModules {
    inherit lib;
    specialArgs = {
      pkgs = fakePkgs;
    };
    modules = [
      ../../modules/services/sandbox.nix
      {
        options = {
          environment = lib.mkOption {
            type = lib.types.attrsOf lib.types.anything;
            default = {};
          };
          aos.activation.stages.host = {
            configuration = lib.mkOption {
              type = lib.types.listOf lib.types.anything;
              default = [];
            };
            supplementalInputs = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [];
            };
          };
        };

        config.aos.sandbox = {
          enable = true;
          rootExemptFromMaxPerUser = true;
          allowKvm = true;
          internet = true;
          buildBroker = {
            enable = true;
            closureManifest = "/etc/aos/sandbox/closure.json";
            parentStoreStage = "/run/aos-sandbox/host-store";
            workerMemoryBytes = 2147483648;
            workerDiskBytes = 8589934592;
            workerCpuPercent = 400;
            workerTasks = 1024;
            maxActiveBuilds = 8;
            maxPromoteBytes = 1073741824;
            maxAddToStoreBytes = 2147483648;
            substituterUrls = ["https://cache.example.invalid"];
            allowOnDemandSubstitute = true;
            readOnlyUpstream = true;
            nixUploadUrl = "https://upload.example.invalid";
            trustedPublicKeys = ["cache.example.invalid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="];
            socketGroup = "builders";
            socketMode = "0660";
          };
          netProxy = {
            enable = true;
            mode = "attenuated-network";
            connectAllowed = true;
            deniedCidrs = ["198.18.0.0/15"];
            deniedHostSuffixes = [".internal" ".corp.example"];
          };
          sandboxes.worker = {
            enable = true;
            dns = true;
            kvm = true;
            allow = ["internet:443/tcp"];
            hostAllowlist = ["github.com" "*.crates.io"];
            proxyOnly = true;
          };
        };
      }
    ];
  };

  retainedHostModules = shimEval.config.aos.activation.stages.host.configuration;
  retainedRawModule = import (builtins.head retainedHostModules) {};
  retainedData = retainedRawModule.aos.sandbox;

  hostStageEval = lib.evalModules {
    inherit lib;
    specialArgs = {
      inherit package;
      dependencies = {
        aos-sbx-init = initPkg;
        conntrack-tools = fakePkgs.conntrack-tools;
        coreutils = mkFixturePkg "coreutils";
        dnsmasq = fakePkgs.dnsmasq;
        iproute2 = fakePkgs.iproute2;
        kmod = fakePkgs.kmod;
        nftables = fakePkgs.nftables;
        nix = mkFixturePkg "nix";
        systemd = mkFixturePkg "systemd";
        terrane = fakePkgs.terrane;
        util-linux = mkFixturePkg "util-linux";
        xfsprogs = fakePkgs.xfsprogs;
      };
    };
    modules = [
      ../../lib/effects/module.nix
      ../../pkgs/system/_service-management/module.nix
      ../../pkgs/system/_aos-configuration-provider/module.nix
      ../../pkgs/filesystem/_aos-filesystem-provider/module.nix
      ../../pkgs/tools/_aos-sandbox/module.nix
      {
        options.aos.kernel.sysctl = lib.mkOption {
          type = lib.types.attrsOf lib.types.str;
          default = {};
        };
      }
      (builtins.head retainedHostModules)
    ];
  };

  hostCfg = hostStageEval.config.aos.sandbox;
  brokerStartArgs =
    (builtins.head hostStageEval.config.aos.services.aos-build-broker.lifecycle.start).executable.arguments;
  netProxyJson = builtins.fromJSON (
    builtins.unsafeDiscardStringContext hostStageEval.config.aos.abilities.configuration.operations.file.effects.aos-net-proxy-config.input.content
  );
  policyJson = builtins.fromJSON (
    builtins.unsafeDiscardStringContext hostStageEval.config.aos.abilities.configuration.operations.file.effects.aos-sandbox-policy.input.content
  );
  workerEffectInput = hostStageEval.config.aos.abilities.sandbox.operations.ensure.effects.worker.input;
  assertionsPass = builtins.all (entry: entry.assertion) hostStageEval.config.assertions;
in {
  topLevelAttributeParity = sorted (builtins.attrNames retainedData) == declaredTopKeys;
  terraneAttributeParity = sorted (builtins.attrNames retainedData.terrane) == declaredTerraneKeys;
  buildBrokerAttributeParity = sorted (builtins.attrNames retainedData.buildBroker) == declaredBuildBrokerKeys;
  netProxyAttributeParity = sorted (builtins.attrNames retainedData.netProxy) == declaredNetProxyKeys;
  sandboxSpecAttributeParity =
    sorted (builtins.attrNames retainedData.sandboxes.worker) == expectedRetainedSandboxSpecKeys;

  hostStageAssertionsPass = assertionsPass;

  hostPolicyValuesPreserved =
    policyJson.rootExemptFromMaxPerUser
    && policyJson.allowKvm
    && hostCfg.rootExemptFromMaxPerUser
    && hostCfg.allowKvm;

  buildBrokerValuesPreserved =
    hostCfg.buildBroker.closureManifest
    == "/etc/aos/sandbox/closure.json"
    && hostCfg.buildBroker.parentStoreStage == "/run/aos-sandbox/host-store"
    && hostCfg.buildBroker.workerMemoryBytes == 2147483648
    && hostCfg.buildBroker.workerDiskBytes == 8589934592
    && hostCfg.buildBroker.workerCpuPercent == 400
    && hostCfg.buildBroker.workerTasks == 1024
    && hostCfg.buildBroker.maxActiveBuilds == 8
    && hostCfg.buildBroker.maxPromoteBytes == 1073741824
    && hostCfg.buildBroker.maxAddToStoreBytes == 2147483648
    && hostCfg.buildBroker.substituterUrls == ["https://cache.example.invalid"]
    && hostCfg.buildBroker.allowOnDemandSubstitute
    && hostCfg.buildBroker.readOnlyUpstream
    && hostCfg.buildBroker.nixUploadUrl == "https://upload.example.invalid"
    && hostCfg.buildBroker.trustedPublicKeys == ["cache.example.invalid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]
    && hostCfg.buildBroker.socketGroup == "builders"
    && hostCfg.buildBroker.socketMode == "0660"
    && builtins.elem "2147483648" brokerStartArgs
    && builtins.elem "8589934592" brokerStartArgs
    && builtins.elem "--allow-on-demand-substitute" brokerStartArgs
    && builtins.elem "--read-only-upstream" brokerStartArgs
    && builtins.elem "--nix-upload-url" brokerStartArgs
    && builtins.elem "https://upload.example.invalid" brokerStartArgs
    && builtins.elem "--trusted-public-key" brokerStartArgs
    && builtins.elem "cache.example.invalid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" brokerStartArgs
    && builtins.elem "builders" brokerStartArgs;

  netProxyValuesPreserved =
    netProxyJson.deniedCidrs
    == ["198.18.0.0/15"]
    && netProxyJson.deniedHostSuffixes == [".internal" ".corp.example"];

  declarativeSandboxValuesPreserved =
    workerEffectInput.kvm
    && workerEffectInput.host_allowlist == ["github.com" "*.crates.io"]
    && workerEffectInput.proxy_only;
}
