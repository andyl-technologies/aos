##! Native kernel policy declarations independent of a selected kernel build.
{
  lib,
  mkDerivation,
}:
mkDerivation {
  pname = "kernel-interface";
  version = "1";
  platformSupport = lib.packagePlatform.presets.linuxPublic;
  module = ./_kernel-interface;
  phases = [
    {
      name = "install";
      script = ''mkdir -p "$out"'';
    }
  ];
  meta.description = "Kernel policy contracts shared by native package modules";
  meta.license = "Apache-2.0";
}
