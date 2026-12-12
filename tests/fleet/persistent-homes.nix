# Persistent home directories enabled from runtime host.nix.
#
# The image is the stock server-test variant with homes disabled. Metadata
# host.nix enables `aos.homes`, declares an interactive account, and seeds a
# skeleton file through native package evaluation and committed activation. The test then proves the account's home is created
# on the state volume with the right ownership, that data written through
# /home and /root lands on /var, and that both survive a reboot.
{
  pkgs,
  systems,
  ...
}: {
  name = "persistent-homes";
  timeout = 1500;
  systemReadyTimeout = 0;

  machines.workstation = {
    system = systems.server-test;
    bootMode = "image";
    imageDiskMiB = 16384;
    memoryMiB = 4096;
    packages = ["aos-test-agent"];
    extraClosures = [pkgs.jq];
    metadata."host.nix" = ''
      {
        aos.provisioning.storage.partitions.var.sizeMin = "2G";
        "aos-test-agent".enable = true;

        aos.homes.enable = true;
        aos.homes.skel.".bashrc".text = "export AOS_HOMES_SKEL=seeded\n";

        aos.users.groups.alice = { gid = 1000; members = []; };
        aos.users.users.alice = {
          uid = 1000;
          group = "alice";
          shell = "${pkgs.bash}/bin/bash";
          description = "Workstation user";
        };
      }
    '';
  };

  testScript =
    # python
    ''
      RUNTIME = "${pkgs.aos.packageRuntime}/bin/aos-package-runtime"
      JQ = "${pkgs.jq}/bin/jq"
      BASH = "${pkgs.bash}/bin/bash"
    ''
    + builtins.readFile ./_persistent-homes.py;
}
