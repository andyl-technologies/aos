##! Production APM evaluation, admission, activation, and retained-build policy.
{
  mkSystem,
  pkgs,
  ...
}: let
  fixture = import ./_nix-daemon-test.nix {inherit mkSystem pkgs;};
in
  fixture.spec
  // {
    name = "nix-daemon-lifecycle";
    testScript =
      fixture.scriptHelpers
      +
      # python
      ''
        COREUTILS_PKG = ${builtins.toJSON "${pkgs.coreutils}"}
        NIX_BUILD = ${builtins.toJSON "${pkgs.nix}/bin/nix-build"}
      ''
      + builtins.readFile ./_nix-daemon-lifecycle.py;
  }
