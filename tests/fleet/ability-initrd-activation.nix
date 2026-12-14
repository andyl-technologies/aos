##! Exercises interrupted native initrd activation and checked host receipt.
{
  lib,
  mkSystem,
  pkgs,
  ...
}: let
  observer = import ./_ability-execution-observer.nix {
    inherit lib pkgs;
    external = true;
  };
  interruptionStateRoot = "/run/aos-initrd-interruption";
  observerUnit = "aos-ability-initrd-interruption-observer.service";
  activatedSystem = mkSystem [
    ../../systems/server-test.nix
    {
      aos.image.erofsCompressionLevel = 1;
      aos.packages.aos = {
        package = pkgs.aos;
        bundle = true;
      };
      aos.packages.aos-test-agent = {
        package = pkgs.aos-test-agent;
        bundle = true;
      };
      aos.packages.aos-ability-boundary-observer = {
        package = observer.package;
        bundle = true;
      };
      aos.boot.initrd.packageRoots = [observer.package];

      aos.activation.stages.host.configuration = [
        (builtins.path {
          path = ./_host-observer-disabled.nix;
          name = "aos-initrd-host-observer-disabled.nix";
        })
      ];
      aos.activation.stages.initrd.configuration = [
        observer.source
        (builtins.path {
          path = ./_initrd-controller-recovery-policy.nix;
          name = "aos-initrd-controller-recovery-policy.nix";
        })
      ];

      # Keep dependent boot jobs waiting through this intentional interruption.
      boot.initrd.systemd.services.aos-ability-initrd-controller = {
        overrideStrategy = "asDropin";
        serviceConfig.RestartMode = "direct";
      };

      # This test endpoint must be live before the ability graph it observes runs.
      boot.initrd.systemd.services.aos-ability-initrd-interruption-observer = {
        description = "Interrupt one returned initrd ability effect";
        path = [pkgs.coreutils];
        requiredBy = ["aos-ability-initrd-controller.service"];
        before = ["aos-ability-initrd-controller.service"];
        unitConfig.DefaultDependencies = "no";
        serviceConfig = {
          Type = "exec";
          Restart = "on-failure";
        };
        script = ''
          mkdir -p -m 0700 ${interruptionStateRoot}
          printf '%s' \
            ${lib.escapeShellArg (builtins.toJSON {
            action = "terminate-peer";
            boundary = "dispatch-returned";
            invocation_action = "apply";
            sequence = "initrd-first-effect";
          })} \
            > ${interruptionStateRoot}/target.json
          exec ${observer.controller}/bin/aos-ability-boundary-controller \
            --state-root ${interruptionStateRoot} \
            serve --socket ${observer.settings.socketPath}
        '';
        postStart = ''
          attempt=0
          while [ "$attempt" -lt 300 ]; do
            test -S ${observer.settings.socketPath} && exit 0
            sleep 0.1
            attempt=$((attempt + 1))
          done
          exit 1
        '';
      };
    }
  ];
  selectedInitrd = activatedSystem.config.system.build.initrdDeploymentBundle.nativeTransaction;
  initrdController =
    (builtins.head (builtins.filter
      (node: builtins.elem "boot-preparations.aos-ability-initrd-controller" node.identity)
      (builtins.attrValues selectedInitrd.graph.nodes)))
    .input;
  observerOrderedBeforeController =
    builtins.elem observerUnit initrdController.dependencies.requires
    && builtins.elem observerUnit initrdController.dependencies.after
    && builtins.elem "initrd-fs.target" initrdController.dependencies.before;
  observerAvailableInInitrd =
    builtins.elem
    (builtins.toString observer.package)
    activatedSystem.config.aos.boot.initrd.runtimeRoots;
  checkedSystem =
    if !observerOrderedBeforeController
    then throw "initrd ability controller must require the interruption observer"
    else if !(builtins.elem "initrd" selectedInitrd.scope)
    then throw "initrd activation must retain its native stage identity"
    else if !observerAvailableInInitrd
    then throw "initrd observer package is absent from the runtime roots"
    else activatedSystem;
in {
  name = "ability-initrd-activation";
  timeout = 600;
  bootTimeout = 300;

  machines.target = {
    system = checkedSystem;
    bootMode = "image";
    imageDiskMiB = 16384;
  };

  testScript =
    # python
    ''
      AOS = "${pkgs.aos}/bin/aos"
      COREUTILS = "${pkgs.coreutils}/bin"
      JQ = "${pkgs.jq}/bin/jq"
      PREPARATION = ${builtins.toJSON activatedSystem.config.aos.boot.preparationExecutable}
      NIX_STORE = "${pkgs.nix}/bin/nix-store"
      INITRD_STATE = ${builtins.toJSON activatedSystem.config.aos.boot.substrateServices.initrdStateDirectory}
      HOST_STATE = ${builtins.toJSON activatedSystem.config.aos.boot.substrateServices.hostStateDirectory}
      INTERRUPTION_STATE = ${builtins.toJSON interruptionStateRoot}
      EXPECTED_SCOPES = ${builtins.toJSON {
        host = activatedSystem.config.system.build.hostDeploymentBundle.nativeTransaction.scope;
        initrd = selectedInitrd.scope;
      }}
    ''
    + builtins.readFile ./_guest_fs_common.py
    + "\n"
    + builtins.readFile ./_ability-initrd-activation.py
    + import ./_bootcommit-retry-check.nix {
      inherit lib pkgs;
      transaction = activatedSystem.config.system.build.hostDeploymentBundle.nativeTransaction;
    };
}
