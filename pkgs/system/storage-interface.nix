##! Shared native storage readiness and policy declarations.
{
  lib,
  mkDerivation,
}:
mkDerivation {
  pname = "storage-interface";
  version = "1";
  platformSupport = lib.packagePlatform.presets.linuxPublic;
  module = ./_storage-interface;
  phases = [
    {
      name = "install";
      script = ''
        mkdir -p "$out"
      '';
    }
  ];
  meta.description = "Typed storage readiness and host policy contracts";
  meta.license = "Apache-2.0";
}
