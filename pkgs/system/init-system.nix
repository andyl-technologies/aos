##! Portable contract for preparing the next startup command.
{
  lib,
  mkDerivation,
}:
mkDerivation {
  pname = "init-system";
  version = "1";
  platformSupport = lib.packagePlatform.presets.linuxAndDarwinPortablePublic;
  module = ./_init-system;
  phases = [
    {
      name = "install";
      script = ''mkdir -p "$out"'';
    }
  ];
  meta.description = "Typed initial process installation contract";
  meta.license = "Apache-2.0";
}
