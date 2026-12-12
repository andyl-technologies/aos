##! Production APM evaluation, admission, activation, and retained-build policy.
{
  mkSystem,
  pkgs,
  ...
}: let
  image = mkSystem ./_nix-daemon-image.nix;
  hostActivator = image.config.aos.services.${image.config.aos.boot.hostActivatorService};
  hostActivatorName =
    if hostActivator.manager_identity != null
    then hostActivator.manager_identity.name
    else hostActivator.service;
  hostActivatorUnit = "${hostActivatorName}.service";
in {
  spec = {
    timeout = 1800;
    bootTimeout = 600;
    systemReadyTimeout = 0;

    machines.builder = {
      system = image;
      memoryMiB = 4096;
      varSizeMiB = 2048;
      packages = ["aos-test-agent"];
      extraClosures = [pkgs.aos pkgs.aos.apm pkgs.bash pkgs.coreutils pkgs.jq pkgs.nix pkgs.python3 pkgs.util-linux];
      metadata."host.nix" = ''
        { config, lib, ... }: {
          aos.getty.autologin.enable = lib.mkForce false;
          aos.abilities.identity.operations.group.effects.build-clients.input = {
            name = "build-clients";
            requested_id = 1000;
          };
          aos.abilities.identity.operations.principal.effects.build-client.input = {
            name = "build-client";
            requested_id = 1000;
            primary_group = config.aos.abilities.identity.operations.group.effects.build-clients.outputs.name;
            home_directory = "/tmp";
          };
          aos.abilities.configuration.operations.file.effects.daemon-client-policy.input = {
            path = "/etc/aos/policy.toml";
            content = "tier = \"privileged\"\n";
            mode = "0644";
          };
        }
      '';
    };
  };

  scriptHelpers =
    # python
    ''
      exec(compile(${builtins.toJSON (builtins.readFile ./native-document-transport.py)},
          "native-document-transport.py", "exec"), globals())

      AOS = ${builtins.toJSON "${pkgs.aos}/bin/aos"}
      BASH = ${builtins.toJSON "${pkgs.bash}/bin/bash"}
      BASH_PKG = ${builtins.toJSON "${pkgs.bash}"}
      JQ = ${builtins.toJSON "${pkgs.jq}/bin/jq"}
      APM = ${builtins.toJSON "${pkgs.aos.apm}/bin/apm"}
      RUNTIME = ${builtins.toJSON "${pkgs.aos.packageRuntime}/bin/aos-package-runtime"}
      NIX = ${builtins.toJSON "${pkgs.nix}/bin/nix-store"}
      PYTHON = ${builtins.toJSON "${pkgs.python3}/bin/python3"}
      SETPRIV = ${builtins.toJSON "${pkgs.util-linux}/bin/setpriv"}
      HOST_ACTIVATOR = ${builtins.toJSON hostActivatorUnit}
    ''
    + builtins.readFile ./_guest_fs_common.py
    + "\n"
    + builtins.readFile ./_nix-daemon-helpers.py
    + "\n";
}
