# lib/testing/module-enforcement/operator-priority.nix — Operator priority band, provenance, and host import checks.
{lib}: let
  fixtures = import ./_fixtures.nix {inherit lib;};
  inherit (fixtures) nestedDecl packageRecord;

  # --- Operator priority-75 band --------------------------------------
  #
  # A bare def from a resolver-supplied `operatorModules` member is lifted to
  # tier 75 and beats a normal package definition (tier 100), regardless of
  # module order. With no `operatorModules` the lift never fires (no-op).
  opDecl = {lib, ...}: {
    options.svc.x = lib.mkOption {
      type = lib.types.str;
      default = "d";
    };
  };

  operatorWins =
    (lib.evalModules {
      modules = [
        opDecl
        {config.svc.x = "from-package";}
      ];
      operatorModules = [{config.svc.x = "from-operator";}];
      inherit lib;
    })
    .config
    .svc
    .x
    == "from-operator";

  # No `operatorModules` => identical to before: last package def wins (lastValue).
  noOperatorNoLift =
    (lib.evalModules {
      modules = [
        opDecl
        {config.svc.x = "a";}
        {config.svc.x = "b";}
      ];
      inherit lib;
    })
    .config
    .svc
    .x
    == "b";

  # mkForce (tier 50) still beats the operator (tier 75): correct band order.
  forceBeatsOperator =
    (lib.evalModules {
      modules = [
        opDecl
        {config.svc.x = lib.mkForce "pkg-force";}
      ];
      operatorModules = [{config.svc.x = "op-bare";}];
      inherit lib;
    })
    .config
    .svc
    .x
    == "pkg-force";

  # Forge guard (M-forgeable-file): provenance is a reserved engine field.
  # Reject a module-authored stamp rather than merely ignoring it, so an
  # ownership audit can never mistake the attempted identity for metadata.
  forgedProvenanceRejected =
    !(
      builtins.tryEval ((lib.evalModules {
          modules = [
            opDecl
            {
              _file = "host.nix";
              _provenance = "operator";
              config.svc.x = "forged-by-package";
            }
          ];
          operatorModules = [{config.svc.x = "true-operator";}];
          inherit lib;
        })
        .config
        .svc
        .x)
    )
    .success;

  nestedPriorityEval = lib.evalModules {
    modules = [nestedDecl];
    packageModules = [
      (packageRecord {
        config.tree.main = {
          left = "package";
          right = "preserved";
        };
      })
    ];
    operatorModules = [{config.tree.main.left = "host";}];
    inherit lib;
  };

  nestedHostPriorityIsLeafScoped =
    nestedPriorityEval.config.tree.main.left
    == "host"
    && nestedPriorityEval.config.tree.main.right == "preserved";

  nestedSubmodulePriorityEval = lib.evalModules {
    modules = [nestedDecl];
    packageModules = [
      (packageRecord {
        config.tree.main.nested = {
          left = "package-left";
          right = "package-right";
        };
      })
    ];
    operatorModules = [{config.tree.main.nested.left = "host-left";}];
    inherit lib;
  };

  nestedSubmoduleHostPriorityIsLeafScoped =
    nestedSubmodulePriorityEval.config.tree.main.nested.left
    == "host-left"
    && nestedSubmodulePriorityEval.config.tree.main.nested.right == "package-right";

  nestedForceBeatsHost =
    (lib.evalModules {
      modules = [nestedDecl];
      packageModules = [(packageRecord {config.tree.main.left = lib.mkForce "forced";})];
      operatorModules = [{config.tree.main.left = "host";}];
      inherit lib;
    })
    .config
    .tree
    .main
    .left
    == "forced";

  hostImportedOwner =
    (lib.evalModules {
      modules = [
        ({lib, ...}: {
          options.artifacts = lib.mkOption {
            type = lib.types.attrsOf lib.types.str;
            default = {};
            extensible = true;
          };
          options.observed = lib.mkOption {type = lib.types.str;};
        })
        ({provenance, ...}: {config.observed = provenance.ownerOfAttr ["artifacts"] "imported";})
      ];
      operatorModules = [{imports = [{config.artifacts.imported = "host";}];}];
      inherit lib;
    })
    .config
    .observed
    == "@host";

  hostImportedNestedValue =
    (lib.evalModules {
      modules = [nestedDecl];
      operatorModules = [{imports = [{config.tree.main.nested.left = "host imported nested";}];}];
      inherit lib;
    })
    .config
    .tree
    .main
    .nested
    .left
    == "host imported nested";

  hostImportKeepsNormalPriority =
    (lib.evalModules {
      modules = [
        ({lib, ...}: {
          options.artifacts = lib.mkOption {
            type = lib.types.attrsOf lib.types.str;
            default = {};
            extensible = true;
          };
        })
      ];
      packageModules = [(packageRecord {config.artifacts.priority = lib.mkOverride 80 "package";})];
      operatorModules = [{imports = [{config.artifacts.priority = "host import";}];}];
      inherit lib;
    })
    .config
    .artifacts
    .priority
    == "package";
in [
  {
    ok = operatorWins && noOperatorNoLift && forceBeatsOperator;
    message = "operator priority bands";
  }
  {
    ok = forgedProvenanceRejected;
    message = "reserved provenance stamp";
  }
  {
    ok = nestedHostPriorityIsLeafScoped && nestedSubmoduleHostPriorityIsLeafScoped && nestedForceBeatsHost;
    message = "nested provenance priority";
  }
  {
    ok = hostImportedOwner && hostImportedNestedValue && hostImportKeepsNormalPriority;
    message = "host import ownership and priority";
  }
]
