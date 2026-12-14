# lib/testing/module-enforcement/_fixtures.nix — Shared synthetic module fixtures.
{lib}: {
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
}
