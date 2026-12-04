##! Checks the native manager-neutral feature schema and portable validation.
{
  lib,
  pkgs,
}: let
  checks = import ../effects/service-management.nix;
in
  assert builtins.all (value: value) (builtins.attrValues checks); true
