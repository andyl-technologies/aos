# lib/testing/module-enforcement/operator-priority.nix — Priority, provenance, ownership, and runtime module checks.
{lib}: let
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
      lib = lib;
    })
    .config
    .svc
    .x
    == "from-operator";
  # No `operatorModules` ⇒ identical to before: last package def wins (lastValue).
  noOperatorNoLift =
    (lib.evalModules {
      modules = [
        opDecl
        {config.svc.x = "a";}
        {config.svc.x = "b";}
      ];
      lib = lib;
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
      lib = lib;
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
          lib = lib;
        })
        .config
        .svc
        .x)
    )
    .success;

  resolverPackageOwner =
    (lib.evalModules {
      modules = [
        ({lib, ...}: {
          options = {
            artifacts = lib.mkOption {
              type = lib.types.attrsOf lib.types.str;
              default = {};
              extensible = true;
            };
            observedOwner = lib.mkOption {type = lib.types.str;};
          };
        })
        ({provenance, ...}: {
          config.observedOwner = provenance.ownerOfAttr ["artifacts"] "pkg.conf";
        })
      ];
      packageModules = [
        {
          name = "redis";
          module = {config.artifacts."pkg.conf" = "value";};
        }
      ];
      lib = lib;
    })
    .config
    .observedOwner
    == "redis";

  nestedDecl = {lib, ...}: {
    options.tree = lib.mkOption {
      type = lib.types.attrsOf (lib.types.submodule {
        options = {
          left = lib.mkOption {type = lib.types.str;};
          right = lib.mkOption {type = lib.types.str;};
          nested = lib.mkOption {
            type = lib.types.submodule {
              options = {
                left = lib.mkOption {
                  type = lib.types.str;
                  default = "default-left";
                };
                right = lib.mkOption {
                  type = lib.types.str;
                  default = "default-right";
                };
              };
            };
            default = {};
          };
        };
      });
      default = {};
      extensible = true;
    };
  };
  packageRecord = module: {
    name = "redis";
    inherit module;
  };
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
  importedForgedFileStaysPackageOwned =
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
      packageModules = [
        (packageRecord {
          imports = [
            {
              _file = "host.nix";
              config.artifacts.imported = "value";
            }
          ];
        })
      ];
      inherit lib;
    })
    .config
    .observed
    == "redis";
  foreignEnableRejected =
    !(builtins.tryEval (
      (lib.evalModules {
        modules = [
          ({lib, ...}: {
            options.nginx.enable = lib.mkOption {
              type = lib.types.bool;
              default = false;
              extensible = false;
            };
          })
        ];
        packageModules = [(packageRecord {config.nginx.enable = true;})];
        inherit lib;
      })
      .config
      .nginx
      .enable
    ))
    .success;
  nestedForeignEnableRejected =
    !(builtins.tryEval (
      (lib.evalModules {
        modules = [
          ({lib, ...}: {
            options.systemd.services = lib.mkOption {
              type = lib.types.attrsOf (lib.types.submodule {
                options.enable = lib.mkOption {
                  type = lib.types.bool;
                  default = false;
                };
              });
              default = {};
              extensible = false;
            };
          })
        ];
        packageModules = [
          {
            name = "redis";
            module.config.systemd.services.victim.enable = true;
          }
        ];
        inherit lib;
      })
      .config
      .systemd
      .services
      .victim
      .enable
    ))
    .success;
  packageModuleArgsRejected =
    !(builtins.tryEval (
      (lib.evalModules {
        modules = [nestedDecl];
        packageModules = [
          (packageRecord {
            config = {
              _module.args.laundered = "value";
              tree.main.left = "package";
            };
          })
        ];
        inherit lib;
      })
      .config
      .tree
      .main
      .left
    ))
    .success;
  uniquePackageDeclarationAccepted =
    (lib.evalModules {
      modules = [];
      packageModules = [
        (packageRecord ({lib, ...}: {
          options.redis.value = lib.mkOption {type = lib.types.str;};
          config.redis.value = "owned";
        }))
      ];
      inherit lib;
    })
    .config
    .redis
    .value
    == "owned";
  duplicatePackageDeclarationRejected =
    !(builtins.tryEval (
      builtins.deepSeq (lib.evalModules {
        modules = [
          ({lib, ...}: {
            options.nginx.foreignDefault = lib.mkOption {
              type = lib.types.bool;
              default = false;
            };
          })
        ];
        packageModules = [
          (packageRecord ({lib, ...}: {
            options.nginx.foreignDefault = lib.mkOption {
              type = lib.types.str;
              default = "laundered";
            };
          }))
        ];
        inherit lib;
      })
      true
    ))
    .success;
  allowedContributionAccepted =
    (lib.evalModules {
      modules = [
        ({lib, ...}: {
          options.nginx.virtualHosts = lib.mkOption {
            type = lib.types.attrsOf lib.types.str;
            default = {};
            extensible = true;
          };
        })
      ];
      packageModules = [(packageRecord {config.nginx.virtualHosts.demo = "ok";})];
      inherit lib;
    })
    .config
    .nginx
    .virtualHosts
    .demo
    == "ok";
  nonExtensibleDefinitionRejected =
    !(builtins.tryEval (
      builtins.deepSeq (lib.evalModules {
        modules = [
          ({lib, ...}: {
            options.nginx.workerProcesses = lib.mkOption {
              type = lib.types.int;
              default = 1;
            };
          })
        ];
        packageModules = [(packageRecord {config.nginx.workerProcesses = 8;})];
        inherit lib;
      })
      true
    ))
    .success;
  undeclaredPackageWriteRejected =
    !(builtins.tryEval (
      builtins.deepSeq (lib.evalModules {
        modules = [];
        packageModules = [(packageRecord {config.undeclared.value = true;})];
        inherit lib;
      })
      true
    ))
    .success;
  mkOrderOwnershipPeeled =
    (lib.evalModules {
      modules = [
        ({lib, ...}: {
          options.rules = lib.mkOption {
            type = lib.types.listOf lib.types.str;
            default = [];
            extensible = true;
          };
          options.observed = lib.mkOption {type = lib.types.str;};
        })
        ({provenance, ...}: {config.observed = provenance.ownerOfListString ["rules"] "ordered";})
      ];
      packageModules = [(packageRecord {config.rules = lib.mkAfter ["ordered"];})];
      inherit lib;
    })
    .config
    .observed
    == "redis";
  mixedDependencyOwnersDetected =
    (lib.evalModules {
      modules = [
        ({lib, ...}: {
          options.artifacts = lib.mkOption {
            type = lib.types.attrsOf (lib.types.submodule {
              options.left = lib.mkOption {
                type = lib.types.str;
                default = "";
              };
              options.right = lib.mkOption {
                type = lib.types.str;
                default = "";
              };
            });
            default = {};
            extensible = true;
          };
          options.observedOwners = lib.mkOption {type = lib.types.listOf lib.types.str;};
        })
        ({provenance, ...}: {config.observedOwners = provenance.dependencyOwnersOfAttr ["artifacts"] "mixed";})
      ];
      packageModules = [
        (packageRecord {config.artifacts.mixed.left = "left";})
        {
          name = "other";
          module.config.artifacts.mixed.right = "right";
        }
      ];
      inherit lib;
    })
    .config
    .observedOwners
    == ["redis" "other"];

  packageValuesAreAtomicForDependencyOwnership = let
    packageLikeValue = {
      outPath = "/nix/store/00000000000000000000000000000000-package";
      internal = throw "dependency ownership traversed package internals";
    };
  in
    (lib.evalModules {
      modules = [
        ({lib, ...}: {
          options = {
            artifacts = lib.mkOption {
              type = lib.types.attrsOf (lib.types.submodule {
                options.package = lib.mkOption {type = lib.types.package;};
              });
              default = {};
              extensible = true;
            };
            observedOwners = lib.mkOption {type = lib.types.listOf lib.types.str;};
          };
          config.artifacts.inert.package = packageLikeValue;
        })
        ({provenance, ...}: {
          config.observedOwners = provenance.dependencyOwnersOfAttr ["artifacts"] "inert";
        })
      ];
      inherit lib;
    })
    .config
    .observedOwners
    == ["@base"];

  packageDefaultDependencyOwner =
    (lib.evalModules {
      modules = [
        ({lib, ...}: {
          options = {
            artifacts = lib.mkOption {
              type = lib.types.attrsOf lib.types.str;
              default = {};
              extensible = true;
            };
            observed = lib.mkOption {type = lib.types.str;};
          };
        })
        ({config, ...}: {config.artifacts.defaulted = config.provider.value;})
        ({provenance, ...}: {config.observed = provenance.ownerOfAttr ["artifacts"] "defaulted";})
      ];
      packageModules = [
        {
          name = "provider";
          module = {lib, ...}: {
            options.provider.value = lib.mkOption {
              type = lib.types.str;
              default = "package default";
            };
          };
        }
      ];
      inherit lib;
    })
    .config
    .observed
    == "provider";

  undeclaredCrossPackageReadRejected =
    !(builtins.tryEval (builtins.toJSON (
      (lib.evalModules {
        modules = [];
        packageModules = [
          {
            name = "provider";
            module = {lib, ...}: {
              options.provider.value = lib.mkOption {type = lib.types.str;};
              config.provider.value = "private";
            };
          }
          {
            name = "consumer";
            module = {
              lib,
              config,
              ...
            }: {
              options.consumer.observed = lib.mkOption {type = lib.types.str;};
              config.consumer.observed = config.provider.value;
            };
          }
        ];
        inherit lib;
      })
      .config
      .consumer
      .observed
    )))
    .success;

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
    ok = operatorWins && noOperatorNoLift && forceBeatsOperator;
    message = "operator priority bands";
  }
  {
    ok = forgedProvenanceRejected;
    message = "reserved provenance stamp";
  }
  {
    ok = resolverPackageOwner;
    message = "resolver package owner";
  }
  {
    ok = nestedHostPriorityIsLeafScoped && nestedSubmoduleHostPriorityIsLeafScoped && nestedForceBeatsHost;
    message = "nested provenance priority";
  }
  {
    ok = importedForgedFileStaysPackageOwned;
    message = "imported forged _file provenance";
  }
  {
    ok =
      foreignEnableRejected
      && nestedForeignEnableRejected
      && allowedContributionAccepted
      && nonExtensibleDefinitionRejected
      && undeclaredPackageWriteRejected;
    message = "actual package write authorization";
  }
  {
    ok = packageModuleArgsRejected;
    message = "package _module.args authorization";
  }
  {
    ok = uniquePackageDeclarationAccepted && duplicatePackageDeclarationRejected;
    message = "package option declaration ownership";
  }
  {
    ok = mkOrderOwnershipPeeled;
    message = "mkOrder ownership";
  }
  {
    ok = mixedDependencyOwnersDetected;
    message = "mixed artifact dependency owners";
  }
  {
    ok = packageValuesAreAtomicForDependencyOwnership;
    message = "package values are atomic for dependency ownership";
  }
  {
    ok = packageDefaultDependencyOwner;
    message = "package option-default dependency owner";
  }
  {
    ok = undeclaredCrossPackageReadRejected;
    message = "undeclared cross-package read";
  }
  {
    ok = hostImportedOwner && hostImportedNestedValue && hostImportKeepsNormalPriority;
    message = "host import ownership and priority";
  }
  {
    ok = runtimeDirectGetsOperatorPriority && runtimeNestedMatchesOperator && runtimeOwnershipMatchesMergePriority && runtimeImportKeepsNormalPriority && runtimeNestedImportKeepsNormalPriority && runtimeProvisioningRejected && runtimeUnknownOptionRejected && runtimeImportedUnknownOptionRejected && runtimeUnknownOptionDeferredForSelection && hostUnknownOptionRemainsLazy;
    message = "runtime module priority, declared surface, and provisioning confinement";
  }
]
