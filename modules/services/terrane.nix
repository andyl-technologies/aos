##! System compatibility shim for the Terrane daemon suite (`aos.terrane.*`).
##!
##! All identities, `/etc/terrane/config.toml` rendering, directory setup,
##! validation assertions, and privilege-separated systemd services live in the
##! native package module `pkgs/tools/_terrane/module.nix`.
##!
##! This shim installs `pkgs.terrane` (pulling its native package module into
##! host activation) and `pkgs.composefs`, and forwards image-time `aos.terrane`
##! settings into host-stage activation configuration.
{
  config,
  lib,
  pkgs,
  packageModulesAvailable ? false,
  hostPackages ? [],
  ...
}: let
  cfg = config.aos.terrane;
  terraneModuleLoaded =
    packageModulesAvailable
    && builtins.any (p: (p.pname or p.name or "") == "terrane") hostPackages;

  retainedHostPolicyData = {
    enable = true;
    inherit
      (cfg)
      storeKind
      storeLocation
      issuers
      ipcDir
      environmentFile
      extraTiers
      exposures
      timing
      gateway
      catalog
      compactor
      gc
      collector
      cache
      fuseMount
      ;
  };

  retainedHostPolicyJsonLiteral =
    builtins.replaceStrings ["\${"] ["\\\${"] (builtins.toJSON (builtins.toJSON retainedHostPolicyData));

  # Materialize with `builtins.toFile` so host-stage evaluation can import this
  # module without triggering IFD under `--option allow-import-from-derivation false`.
  terraneHostPolicy = builtins.toFile "aos-terrane-host-policy.nix" ''
    {...}: {
      aos.terrane = builtins.fromJSON ${retainedHostPolicyJsonLiteral};
    }
  '';
in {
  imports = lib.optionals (!terraneModuleLoaded) [../../pkgs/tools/_terrane/options.nix];

  config = lib.mkIf cfg.enable {
    aos.activation.stages.host.configuration = [terraneHostPolicy];

    environment.systemPackages = [pkgs.terrane pkgs.composefs];
  };
}
