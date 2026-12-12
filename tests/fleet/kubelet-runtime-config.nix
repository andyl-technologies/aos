##! Standalone kubelet and containerd runtime-configuration lifecycle.
{
  mkSystem,
  pkgs,
  ...
}: let
  runtimeSystem = mkSystem [
    ../../systems/server-test.nix
    {
      environment.systemPackages = [pkgs.containerd pkgs.kubelet];
      containerd.enable = false;
      kubelet.enable = false;
    }
  ];
in {
  name = "kubelet-runtime-config";
  timeout = 1800;
  bootTimeout = 600;
  systemReadyTimeout = 0;

  machines.node = {
    system = runtimeSystem;
    memoryMiB = 4096;
    varSizeMiB = 4096;
    packages = [
      "aos-test-agent"
    ];
    extraClosures = [pkgs.crictl pkgs.curl pkgs.grep pkgs.jq];
    metadata."host.nix" = ''
      {
        aos.networking.hostName = "standalone-kubelet";
      }
    '';
  };

  testScript =
    # python
    ''
      APM = ${builtins.toJSON "${pkgs.aos.apm}/bin/apm"}
      CRICTL = ${builtins.toJSON "${pkgs.crictl}/bin/crictl"}
      CURL = ${builtins.toJSON "${pkgs.curl}/bin/curl"}
      GREP = ${builtins.toJSON "${pkgs.grep}/bin/grep"}
      JQ = ${builtins.toJSON "${pkgs.jq}/bin/jq"}
    ''
    + builtins.readFile ./_guest_fs_common.py
    + "\n"
    + builtins.readFile ./_kubelet-runtime-config.py;
}
