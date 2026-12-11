##! System compatibility shim for AOS local sandboxes (`aos.sandbox.*`).
##!
##! All host policy, identities, kernel modules, sysctls, services, and
##! declarative sandbox reconciliation (`aos.abilities.sandbox.operations.ensure`)
##! live in the native package module `pkgs/tools/_aos-sandbox/module.nix`.
##!
##! This shim:
##! - installs `pkgs.aos-sandbox` (which pulls its native package module into
##!   host activation) and optional `pkgs.terrane`;
##! - builds tailored sandbox images via `pkgs.mkSandboxImage` when a
##!   declarative sandbox specifies host-time `packages` or `modules`, and
##!   auto-registers them in `aos.sandbox.images`;
##! - resolves `configFiles` + `configuration` into `configModules` (capped at
##!   64 KiB) for the native sandbox ability handler.
{
  config,
  lib,
  pkgs,
  packageModulesAvailable ? false,
  hostPackages ? [],
  ...
}: let
  cfg = config.aos.sandbox;
  sandboxModuleLoaded =
    packageModulesAvailable
    && builtins.any (p: (p.pname or p.name or "") == "aos-sandbox") hostPackages;

  enabledSandboxes = lib.filterAttrs (_: sbx: sbx.enable) cfg.sandboxes;

  # Build a tailored sandbox image via `pkgs.mkSandboxImage` for any declarative
  # sandbox that requests host-time `packages` or `modules`.
  tailoredImageFor = name: sbx:
    if sbx.packages != [] || sbx.modules != []
    then "${pkgs.mkSandboxImage {
      name = "aos-sandbox-${name}";
      packages = sbx.packages;
      modules = sbx.modules;
    }}"
    else "${pkgs.aos-sandbox-base-image}";

  tailoredImages = lib.mapAttrs tailoredImageFor enabledSandboxes;

  sanitizeStem = raw: let
    base = builtins.baseNameOf (builtins.toString raw);
    stripped = lib.removeSuffix ".nix" base;
    chars = lib.stringToCharacters stripped;
    clean = lib.concatStrings (map (c:
      if builtins.match "[A-Za-z0-9._-]" c != null
      then c
      else "-")
    chars);
  in
    if clean == ""
    then "module"
    else builtins.substring 0 48 clean;

  pad2 = n:
    if n < 10
    then "0${toString n}"
    else toString n;

  resolvedConfigModulesFor = name: sbx: let
    fileMods =
      lib.imap (idx: file: {
        name = "00-host-${pad2 idx}-${sanitizeStem file}.nix";
        content = builtins.readFile file;
      })
      sbx.configFiles;
    inlineMod = lib.optional (sbx.configuration != null) {
      name = "00-host-${pad2 (builtins.length sbx.configFiles)}-${sanitizeStem name}.nix";
      content = sbx.configuration;
    };
  in
    fileMods ++ inlineMod;
in {
  imports = lib.optionals (!sandboxModuleLoaded) [../../pkgs/tools/_aos-sandbox/options.nix];

  config = lib.mkIf cfg.enable {
    environment.systemPackages =
      [
        pkgs.aos-sandbox
        pkgs.conntrack-tools
        pkgs.dnsmasq
        pkgs.iproute2
        pkgs.kmod
        pkgs.nftables
        pkgs.xfsprogs
      ]
      ++ lib.optional cfg.terrane.enable pkgs.terrane;

    aos.sandbox.images = lib.mkDefault (
      lib.unique (["${pkgs.aos-sandbox-base-image}"] ++ builtins.attrValues tailoredImages)
    );

    aos.sandbox._resolvedSandboxImages = tailoredImages;
    aos.sandbox._resolvedSandboxConfigModules = lib.mapAttrs resolvedConfigModulesFor enabledSandboxes;
  };
}
