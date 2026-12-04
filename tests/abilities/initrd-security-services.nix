##! Native package-owned initrd identity and whole-root verification declarations.
{
  lib,
  pkgs,
}: let
  checks = import ../effects/boot-consumers.nix;
in
  assert builtins.all (value: value) (builtins.attrValues checks); true
