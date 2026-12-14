##! Persistent HTTP/TLS workload across reload rejection and guest reboot.
##! This is a controlled regression fixture, not a published-image attestation.
{
  pkgs,
  mkSystem,
  ...
}: let
  system = mkSystem [
    ../../systems/server-test.nix
    {
      systemd.services.qualification-nginx = {
        description = "Qualification HTTP and TLS workload";
        wantedBy = ["multi-user.target"];
        after = ["local-fs.target"];
        unitConfig.ConditionPathExists = "/var/lib/qualification/nginx.conf";
        serviceConfig = {
          Type = "simple";
          ExecStart = "${pkgs.nginx}/bin/nginx -c /var/lib/qualification/nginx.conf -g 'daemon off;'";
          ExecReload = "${pkgs.nginx}/bin/nginx -c /var/lib/qualification/nginx.conf -s reload";
          Restart = "on-failure";
        };
      };
    }
  ];
in {
  name = "qualification-workload";
  timeout = 2400;
  bootTimeout = 900;
  systemReadyTimeout = 300;
  machines.target = {
    inherit system;
    memoryMiB = 3072;
    varSizeMiB = 2048;
    extraClosures = [pkgs.nginx pkgs.openssl pkgs.curl];
  };
  testScript =
    # python
    ''
      CURL = ${builtins.toJSON "${pkgs.curl}/bin/curl"}
      NGINX = ${builtins.toJSON "${pkgs.nginx}/bin/nginx"}
      OPENSSL = ${builtins.toJSON "${pkgs.openssl}/bin/openssl"}
    ''
    + builtins.readFile ./_qualification-workload.py;
}
