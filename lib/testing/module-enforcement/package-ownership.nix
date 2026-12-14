# lib/testing/module-enforcement/package-ownership.nix — Package ownership, write authorization, and dependency provenance checks.
{lib}: let
  fixtures = import ./_fixtures.nix {inherit lib;};
  inherit (fixtures) nestedDecl packageRecord;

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
      inherit lib;
    })
    .config
    .observedOwner
    == "redis";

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
in [
  {
    ok = resolverPackageOwner;
    message = "resolver package owner";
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
]
