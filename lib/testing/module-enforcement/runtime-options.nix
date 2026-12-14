# lib/testing/module-enforcement/runtime-options.nix — Runtime module priority, declared surface, and provisioning confinement checks.
{lib}: let
  fixtures = import ./_fixtures.nix {inherit lib;};
  inherit (fixtures) nestedDecl packageRecord;

  runtimeDirectGetsOperatorPriority =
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
      packageModules = [(packageRecord {config.artifacts.priority = "package";})];
      runtimeModules = [{config.artifacts.priority = "runtime";}];
      inherit lib;
    })
    .config
    .artifacts
    .priority
    == "runtime";

  runtimeNestedMatchesOperator = let
    operatorValue =
      (lib.evalModules {
        modules = [nestedDecl];
        operatorModules = [{config.tree.main.nested.left = "nested operator";}];
        inherit lib;
      })
      .config
      .tree
      .main
      .nested
      .left;
    runtimeValue =
      (lib.evalModules {
        modules = [nestedDecl];
        runtimeModules = [{config.tree.main.nested.left = "nested operator";}];
        inherit lib;
      })
      .config
      .tree
      .main
      .nested
      .left;
  in
    runtimeValue == operatorValue && runtimeValue == "nested operator";

  runtimeOwnershipMatchesMergePriority =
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
        ({provenance, ...}: {config.observed = provenance.ownerOfAttr ["artifacts"] "priority";})
      ];
      packageModules = [(packageRecord {config.artifacts.priority = lib.mkOverride 80 "package";})];
      runtimeModules = [{config.artifacts.priority = "runtime";}];
      inherit lib;
    })
    .config
    .observed
    == "@host";

  runtimeImportKeepsNormalPriority =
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
      runtimeModules = [{imports = [{config.artifacts.priority = "runtime import";}];}];
      inherit lib;
    })
    .config
    .artifacts
    .priority
    == "package";

  runtimeNestedImportKeepsNormalPriority =
    (lib.evalModules {
      modules = [nestedDecl];
      packageModules = [(packageRecord {config.tree.main.nested.left = lib.mkOverride 80 "package";})];
      runtimeModules = [{imports = [{config.tree.main.nested.left = "runtime import";}];}];
      inherit lib;
    })
    .config
    .tree
    .main
    .nested
    .left
    == "package";

  runtimeProvisioningRejected =
    !(builtins.tryEval ((lib.evalModules {
        modules = [
          ({lib, ...}: {
            options.aos.provisioning.test = lib.mkOption {type = lib.types.str;};
          })
        ];
        runtimeModules = [{config.aos.provisioning.test = "forbidden";}];
        inherit lib;
      })
      .config
      .aos
      .provisioning
      .test))
    .success;

  runtimeUnknownOptionRejected =
    !(builtins.tryEval ((lib.evalModules {
        modules = [
          ({lib, ...}: {
            options.known = lib.mkOption {type = lib.types.bool;};
          })
        ];
        runtimeModules = [
          {
            config = {
              known = true;
              unknown.value = true;
            };
          }
        ];
        inherit lib;
      })
      .config
      .known))
    .success;

  runtimeImportedUnknownOptionRejected =
    !(builtins.tryEval ((lib.evalModules {
        modules = [
          ({lib, ...}: {
            options.known = lib.mkOption {type = lib.types.bool;};
          })
        ];
        runtimeModules = [
          {
            imports = [
              {
                config = {
                  known = true;
                  unknown.value = true;
                };
              }
            ];
          }
        ];
        inherit lib;
      })
      .config
      .known))
    .success;

  runtimeUnknownOptionDeferredForSelection =
    (lib.evalModules {
      modules = [../../../modules/base/host-selection.nix];
      runtimeModules = [
        {
          config = {
            aos.apm.desiredPackages = ["nginx"];
            environment.etc."runtime-selection/deferred.conf".mode = "0644";
          };
        }
      ];
      enforceRuntimeDeclarations = false;
      inherit lib;
    })
    .config
    .aos
    .apm
    .desiredPackages
    == ["nginx"];

  hostUnknownOptionRemainsLazy =
    (lib.evalModules {
      modules = [
        ({lib, ...}: {
          options.known = lib.mkOption {type = lib.types.bool;};
        })
      ];
      operatorModules = [
        {
          config = {
            known = true;
            unknown.value = true;
          };
        }
      ];
      inherit lib;
    })
    .config
    .known;
in [
  {
    ok =
      runtimeDirectGetsOperatorPriority
      && runtimeNestedMatchesOperator
      && runtimeOwnershipMatchesMergePriority
      && runtimeImportKeepsNormalPriority
      && runtimeNestedImportKeepsNormalPriority
      && runtimeProvisioningRejected
      && runtimeUnknownOptionRejected
      && runtimeImportedUnknownOptionRejected
      && runtimeUnknownOptionDeferredForSelection
      && hostUnknownOptionRemainsLazy;
    message = "runtime module priority, declared surface, and provisioning confinement";
  }
]
