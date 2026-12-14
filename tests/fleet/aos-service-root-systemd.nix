# tests/fleet/aos-service-root-systemd.nix — Trusted overlay helper unit context.
{
  mkSystem,
  pkgs,
  ...
}: let
  payload = pkgs.runCommand "aos-service-root-systemd-payload" {} ''
    mkdir -p $out/share
    printf immutable > $out/share/payload
  '';
  system = mkSystem [
    ../../systems/server-test.nix
    {
      environment.systemPackages = [
        pkgs.aos-service-root
        pkgs.util-linux
        payload
      ];

      # This is the exact privilege and sandbox contract emitted for every
      # confined, non-verity package service root preparation unit.
      systemd.services.aos-service-root-systemd-test = {
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.aos-service-root}/bin/aos-service-root prepare systemd-test ${payload} workload.service";
          ExecStop = "${pkgs.aos-service-root}/bin/aos-service-root cleanup systemd-test ${payload} workload.service";
          ExecStopPost = "${pkgs.aos-service-root}/bin/aos-service-root cleanup systemd-test ${payload} workload.service";
          CapabilityBoundingSet = "CAP_DAC_OVERRIDE CAP_MKNOD CAP_SYS_ADMIN";
          AmbientCapabilities = "CAP_DAC_OVERRIDE CAP_MKNOD CAP_SYS_ADMIN";
          PrivateMounts = false;
          NoNewPrivileges = false;
          RestrictAddressFamilies = "AF_UNIX";
          UMask = "0077";
        };
      };

      # Exercise the consumer side of the contract as an unprivileged dynamic
      # identity. This catches traversal failures in the host-side root path
      # as well as missing systemd directory and store bind mountpoints.
      systemd.services.workload = {
        after = ["aos-service-root-systemd-test.service"];
        requires = ["aos-service-root-systemd-test.service"];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          DynamicUser = true;
          RootDirectory = "/run/aos/service-roots/systemd-test/workload.service/merged";
          BindReadOnlyPaths = "/nix/store";
          StateDirectory = "aos-service-root-workload";
          RuntimeDirectory = "aos-service-root-workload";
          LogsDirectory = "aos-service-root-workload";
          ProtectSystem = "strict";
          ExecStart = "${pkgs.bash}/bin/bash -c 'grep -qx immutable /share/payload && printf state > /var/lib/aos-service-root-workload/state && printf runtime > /run/aos-service-root-workload/runtime && printf log > /var/log/aos-service-root-workload/log'";
        };
      };
    }
  ];
in {
  name = "aos-service-root-systemd";
  timeout = 240;

  machines.vm = {inherit system;};

  testScript =
    # python
    ''
      PAYLOAD = ${builtins.toJSON "${payload}"}
    ''
    + builtins.readFile ./_aos-service-root-systemd.py;
}
