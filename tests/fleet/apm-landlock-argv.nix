# tests/fleet/apm-landlock-argv.nix - Native service argv preservation.
#
# The service-management handler renders package-authored Exec* arguments into
# the native systemd unit. Each argument must reach the process unchanged,
# including whitespace, shell metacharacters, quotes, and colons. Package
# service units run the declared executable directly; no Landlock wrapper is
# inserted in front of it. The recorder writes the argv it received into its
# persistent state directory.
{
  mkSystem,
  pkgs,
  ...
}: let
  system = mkSystem [
    ../../systems/server.nix
    {
      aos.packages.landlock-argv-test = {
        package = pkgs.landlock-argv-test;
        bundle = true;
      };
    }
  ];
in {
  name = "apm-landlock-argv";
  timeout = 600;

  machines.vm = {
    inherit system;
    # Package activation measures PCR 15 while seeding the package profile.
    tpm = true;
    packages = ["landlock-argv-test"];
  };

  testScript = builtins.readFile ./_apm-landlock-argv.py;
}
