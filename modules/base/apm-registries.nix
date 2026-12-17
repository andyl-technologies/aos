##! modules/base/apm-registries.nix — Baked registry trust anchors
##!
##! Declares `aos.apm.registries`, which bakes a registry configuration
##! and its initial trust anchor into the image:
##!
##!   - `/etc/apm/registries.d/<name>.toml` — registry URL, signed channel,
##!     priority, bootstrap cache endpoints, and `[registry.signing]` with the
##!     first trust key as the bootstrap anchor and an explicit provenance
##!     signer allowlist for privileged shared-root ownership.
##!   - `/etc/apm/trusted-keys.d/<name>.pub` — every trust key, one per
##!     line (`apm` reads this directory in both profile scopes).
##!   - `/etc/apm/trusted-sb-certs.d/<name>.pem` — the registry's
##!     additional Secure Boot db certificates (`sbDbCerts`). `apm` does
##!     not read this file; the same certificates join the image's
##!     recovery db trust set, which authorizes recovery UKIs and signed
##!     slot manifests.
##!   - `/etc/apm/trusted-config-keys.d/<op>.pub` — provisioning-signing
##!     key(s) (`aos.apm.configKeys`). Under signed provisioning policy, the
##!     initrd verifies the complete input against the same public anchors
##!     copied into its measured closure before extracting storage or host
##!     configuration.
##!
##! This is the out-of-band root of trust: first contact with the
##! registry verifies against these keys, and all later key rotation
##! flows in-band through the registry's signed git history. Updating
##! the baked anchor is an ordinary image rebuild; day-to-day rotation
##! reaches deployed machines on their next sync without an image
##! change.
{
  config,
  lib,
  packageModulesAvailable ? false,
  ...
}: let
  cfg = config.aos.apm.registries;
  configKeys = config.aos.apm.configKeys;
  registryRenderer = import ./_apm-registry-renderer.nix {inherit lib;};
  inherit
    (registryRenderer)
    registryNamePattern
    registryToml
    registryType
    trustedKeys
    trustedSbCerts
    trustKeyPattern
    validRegistryUrl
    ;
  requireRegistrySigning =
    (config.aos.profiles.canonicalRelease.enable or false)
    || (config.aos.security.level or null) == "hardened";
in {
  imports = lib.optional (!packageModulesAvailable) ../../pkgs/tools/_aos-metadata-provider/policy.nix;
  options.aos.apm.registries = lib.mkOption {
    default.andyl = {
      url = "https://cdn.aos.andyl.org/";
      trustKeys = [
        "andyl:Ed25519:AAAAC3NzaC1lZDI1NTE5AAAAIJiuCf/fX/rsn5ODyT5ebEVtabAmZceKi2aD+cBWjWKL" # louis@
      ];
    };
    description = ''
      Package registries, signed channels, and bootstrap cache endpoints baked
      into the image with their trust anchors. Registries track the `stable`
      channel unless an entry selects another channel explicitly.
      Each entry writes `/etc/apm/registries.d/<name>.toml` and
      `/etc/apm/trusted-keys.d/<name>.pub`, so `apm` verifies the
      registry out of the box without any manual `apr trust pin`.
    '';
    type = lib.types.attrsOf registryType;
  };

  config = {
    assertions = lib.flatten (lib.mapAttrsToList (
        name: registry:
          [
            {
              assertion = builtins.match registryNamePattern name != null;
              message = ''
                aos.apm.registries.${name}: registry names must match
                ${registryNamePattern} (ASCII letters, digits, '-' and '_').
              '';
            }
            {
              assertion = validRegistryUrl registry.url;
              message = ''
                aos.apm.registries.${name}: url '${registry.url}' must be a clean
                https:// URL or loopback http://127.0.0.1 / http://[::1] URL
                without credentials, fragments, quotes, whitespace, or control
                characters.
              '';
            }
            {
              assertion = !requireRegistrySigning || registry.required;
              message = ''
                aos.apm.registries.${name}: signing.required cannot be false when
                aos.profiles.canonicalRelease.enable or aos.security.level = "hardened"
                is active.
              '';
            }
          ]
          ++ builtins.map (cache: {
            assertion = validRegistryUrl cache.url;
            message = ''
              aos.apm.registries.${name}: cache url '${cache.url}' must be a clean
              https:// URL or loopback http://127.0.0.1 / http://[::1] URL
              without credentials, fragments, quotes, whitespace, or control
              characters.
            '';
          })
          registry.caches
          ++ builtins.map (key: {
            assertion = builtins.match (trustKeyPattern name) key != null;
            message = ''
              aos.apm.registries.${name}: trust key '${key}' must be
              '${name}:Ed25519:<base64>' (the registry prefix has to match
              the attribute name).
            '';
          })
          registry.trustKeys
      )
      cfg);

    environment.etc = lib.mkMerge (
      (lib.mapAttrsToList (name: registry:
        {
          "apm/registries.d/${name}.toml".text = registryToml name registry;
          "apm/trusted-keys.d/${name}.pub".text = trustedKeys registry;
        }
        // lib.optionalAttrs (registry.sbDbCerts != []) {
          "apm/trusted-sb-certs.d/${name}.pem".text = trustedSbCerts registry;
        })
      cfg)
      ++ (lib.mapAttrsToList (op: keys: {
          "apm/trusted-config-keys.d/${op}.pub".text =
            lib.concatMapStrings (key: key + "\n") keys;
        })
        configKeys)
    );
  };
}
