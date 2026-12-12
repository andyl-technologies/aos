##! Retains the exact pending daemon invocation after an exhausted build slice.
{
  mkSystem,
  pkgs,
  ...
}: let
  fixture = import ./_nix-daemon-test.nix {inherit mkSystem pkgs;};
in
  fixture.spec
  // {
    name = "nix-daemon-policy-failure";
    testScript =
      fixture.scriptHelpers
      + builtins.readFile ./_nix-daemon-policy-failure.py;
  }
