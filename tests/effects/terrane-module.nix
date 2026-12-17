##! Verifies the native `terrane` package module evaluates cleanly without system modules.
let
  lib = import ../../lib {system = "x86_64-linux";};
  package = {
    type = "derivation";
    name = "terrane-fixture";
    outPath = import ./_fixture-payload.nix "terrane";
  };
  issuer = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  snapshotKey = "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  tsKey = "2123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  evaluate = configuration:
    lib.evalModules {
      inherit lib;
      specialArgs = {
        inherit package;
        dependencies = {
          coreutils = package;
          systemd = package;
        };
      };
      modules = [
        ../../lib/effects/module.nix
        ../../pkgs/system/_service-management/module.nix
        ../../pkgs/system/_aos-configuration-provider/module.nix
        ../../pkgs/filesystem/_aos-filesystem-provider/module.nix
        ../../pkgs/tools/_terrane/module.nix
        configuration
      ];
    };
  assertionsPass = result: builtins.all (entry: entry.assertion) result.config.assertions;

  disabled = evaluate {};
  full = evaluate {
    aos.terrane = {
      enable = true;
      issuers = [issuer];
      gateway.enable = true;
      collector.enable = true;
      catalog = {
        enable = true;
        catalogId = "0102030405060708090a0b0c0d0e0f10";
        snapshotKeys = [snapshotKey];
        tsKeys = [tsKey];
      };
      compactor = {
        enable = true;
        snapshotKeyFile = "/var/lib/terrane/keys/snapshot.key";
        tsKeyFile = "/var/lib/terrane/keys/ts.key";
      };
      cache = {
        enable = true;
        directory = "/var/cache/terrane";
        domains.public = {
          domain = "public";
          projectId = 500;
        };
      };
      fuseMount = {
        enable = true;
        indexPath = "/var/lib/terrane/index.bin";
        mountpoint = "/mnt/terrane";
        mode = "following";
      };
    };
  };
  invalidNoIssuers = evaluate {
    aos.terrane.enable = true;
  };
  services = full.config.aos.services;
  files = full.config.aos.abilities.configuration.operations.file.effects;
  groups = full.config.aos.abilities.identity.operations.group.effects;
  principals = full.config.aos.abilities.identity.operations.principal.effects;
in {
  disabledEmitsNoServicesOrFiles =
    builtins.all (service: !service.enable) (builtins.attrValues disabled.config.aos.services)
    && disabled.config.aos.abilities.serviceManagement.operations.realize.effects == {}
    && disabled.config.aos.abilities.configuration.operations.file.effects == {};
  fullStackPassesAssertions = assertionsPass full;
  invalidNoIssuersRejected = !(assertionsPass invalidNoIssuers);
  provisionsAllTerraneIdentities =
    builtins.length (builtins.attrNames groups)
    == 7
    && builtins.length (builtins.attrNames principals) == 6
    && groups.terraned.input.requested_id == 420
    && groups.terrane-reapi.input.requested_id == 426;
  rendersConfigToml =
    files.terrane-config.input.path
    == "/etc/terrane/config.toml"
    && lib.hasInfix issuer files.terrane-config.input.content
    && lib.hasInfix "[catalog]" files.terrane-config.input.content
    && lib.hasInfix "[compactor]" files.terrane-config.input.content
    && lib.hasInfix "[gc]" files.terrane-config.input.content;
  wiresAllNativeServices =
    services.terrane-accounts.enable
    && services.terraned.enable
    && services.terrane-gc.enable
    && services.terrane-compact.enable
    && services.terrane-cache-setup.enable
    && services.terrane-seal.enable
    && services.terrane-cached.enable
    && services.terrane-cache-setup-public.enable
    && services.terrane-seal-public.enable
    && services.terrane-cached-public.enable
    && services.terrane-fuse.enable
    && services.terrane-fuse.reload.strategy == "signal"
    && services.terrane-fuse.reload.signal == "HUP";
}
