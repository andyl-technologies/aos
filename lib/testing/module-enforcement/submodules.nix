# lib/testing/module-enforcement/submodules.nix — Submodule visibility and composition checks.
{lib}: let
  # --- types.submodule public value ----------------------------------
  submoduleVisibilityDeclaration = {lib, ...}: {
    options = {
      strictRecord = lib.mkOption {
        type = lib.types.submodule {
          _module.strict = true;
          options.value = lib.mkOption {type = lib.types.str;};
        };
      };
      freeformRecord = lib.mkOption {
        type = lib.types.submodule {
          freeformType = lib.types.attrs;
          options.declared = lib.mkOption {type = lib.types.str;};
        };
      };
      nestedRecord = lib.mkOption {
        type = lib.types.submodule {
          options.inner = lib.mkOption {
            type = lib.types.submodule {
              options.value = lib.mkOption {type = lib.types.str;};
            };
          };
        };
      };
    };
  };
  submoduleVisibilityEvaluation = lib.evalModules {
    modules = [
      submoduleVisibilityDeclaration
      {
        strictRecord.value = "strict";
        freeformRecord = {
          declared = "declared";
          extra = "freeform";
        };
        nestedRecord.inner.value = "nested";
      }
    ];
    inherit lib;
  };
  strictSubmodulePublic =
    submoduleVisibilityEvaluation.config.strictRecord
    == {value = "strict";};
  freeformSubmodulePublic =
    submoduleVisibilityEvaluation.config.freeformRecord
    == {
      declared = "declared";
      extra = "freeform";
    };
  nestedSubmodulePublic =
    submoduleVisibilityEvaluation.config.nestedRecord
    == {inner = {value = "nested";};};
  strictSubmoduleRejectsUndeclared =
    !(
      builtins.tryEval
      (lib.evalModules {
        modules = [
          submoduleVisibilityDeclaration
          {
            strictRecord = {
              value = "strict";
              extra = "forbidden";
            };
          }
        ];
        inherit lib;
      })
      .config
      .strictRecord
    )
    .success;

  composedServiceEvaluation = lib.evalModules {
    inherit lib;
    modules = [
      {
        options.services = lib.mkOption {
          type = lib.types.attrsOf (lib.types.submodule {
            config._module.strict = true;
            options.command = lib.mkOption {type = lib.types.str;};
          });
          default = {};
        };
        config.services.web.command = "serve";
      }
      {
        options.services = lib.mkOption {
          type = lib.types.attrsOf (lib.types.submodule {
            options.order.after = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [];
            };
          });
          default = {};
        };
        config.services.web.order.after = ["database"];
      }
    ];
  };
  composedServiceOptions =
    composedServiceEvaluation.config.services.web
    == {
      command = "serve";
      order.after = ["database"];
    };
  composedServiceRejectsUnknown =
    !(builtins.tryEval
      (composedServiceEvaluation.extendModules {
        modules = [{services.web.unknown = true;}];
      })
      .config
      .services
      .web)
    .success;
  deferredServiceFeatureEvaluation = lib.evalModules {
    inherit lib;
    modules = [
      ({config, ...}: {
        options.serviceFeatures = lib.mkOption {
          type = lib.types.listOf lib.types.deferredModule;
          default = [];
        };
        options.services = lib.mkOption {
          type = lib.types.attrsOf (lib.types.submodule (
            [{config._module.strict = true;}]
            ++ config.serviceFeatures
          ));
          default = {};
        };
      })
      {
        serviceFeatures = [
          {options.command = lib.mkOption {type = lib.types.str;};}
          {
            options.order.after = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [];
            };
          }
        ];
        services.web = {
          command = "serve";
          order.after = ["database"];
        };
      }
    ];
  };
  deferredServiceFeaturesCompose =
    deferredServiceFeatureEvaluation.config.services.web
    == {
      command = "serve";
      order.after = ["database"];
    };
  serviceModuleEvaluation = lib.evalModules {
    inherit lib;
    modules = [
      ({config, ...}: {
        options.aos.services = lib.mkOption {
          type = lib.types.lazyAttrsOf (lib.types.submodule ({name, ...}: {
            options =
              if name == "first"
              then {
                enable = lib.mkOption {
                  type = lib.types.bool;
                  default = false;
                };
              }
              else if name == "second"
              then {
                command = lib.mkOption {
                  type = lib.types.str;
                  default = "idle";
                  description = "The second service command.";
                };
              }
              else {};
          }));
          default = {};
        };
        config = lib.mkMerge [
          {aos.services.first = {};}
          {aos.services.second = {};}
          (lib.mkIf config.aos.services.first.enable {
            aos.services.second.command = "run";
          })
        ];
      })
      {
        options.aos.services = lib.mkOption {
          type = lib.types.lazyAttrsOf (lib.types.submodule {
            options.extensions.start.command = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
            };
          });
          default = {};
        };
        config.aos.services.second.extensions.start.command = "start";
      }
      {
        options.aos.services = lib.mkOption {
          type = lib.types.lazyAttrsOf (lib.types.submodule ({config, ...}: {
            options.extensions.order.after = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [];
            };
            config.extensions.order.after =
              lib.mkIf
              (config.extensions.start.command == "start")
              ["first"];
          }));
          default = {};
        };
      }
    ];
  };
  serviceModulesAvoidSiblingCycle =
    serviceModuleEvaluation.config.aos.services.second.command == "idle";
  serviceModulesCompose =
    serviceModuleEvaluation.config.aos.services.second.extensions
    == {
      start.command = "start";
      order.after = ["first"];
    };
  serviceModulesProjectNestedOptions =
    builtins.any
    (declaration:
      declaration.pathStr
      == "command"
      && declaration.description == "The second service command.")
    (lib.submoduleOptionDeclarations
      serviceModuleEvaluation.options.aos.services.type._elementType
      ["aos" "services" "second"]);
  serviceModulesEmitNamedSubmoduleDecls =
    builtins.any
    (declaration:
      declaration.path == ["aos" "services" "first" "enable"])
    serviceModuleEvaluation._optionDecls
    && builtins.any
    (declaration:
      declaration.path
      == ["aos" "services" "second" "command"]
      && declaration.description == "The second service command.")
    serviceModuleEvaluation._optionDecls
    && !(builtins.any
      (declaration:
        declaration.path == ["aos" "services" "second" "extensions" "start" "command"])
      serviceModuleEvaluation._optionDecls);
in [
  {
    ok =
      strictSubmodulePublic
      && freeformSubmodulePublic
      && nestedSubmodulePublic
      && strictSubmoduleRejectsUndeclared;
    message = "submodule hides engine metadata and preserves strict/freeform/nested semantics";
  }
  {
    ok =
      composedServiceOptions
      && composedServiceRejectsUnknown
      && deferredServiceFeaturesCompose
      && serviceModulesAvoidSiblingCycle
      && serviceModulesCompose
      && serviceModulesProjectNestedOptions
      && serviceModulesEmitNamedSubmoduleDecls;
    message = "feature modules compose one strict named submodule";
  }
]
