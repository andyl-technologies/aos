##! Portable installation of retained initial process configuration.
{
  lib,
  mkDerivation,
  init-system,
  aos-configuration-provider,
}:
mkDerivation {
  pname = "aos-init-provider";
  version = "1";
  platformSupport = lib.packagePlatform.presets.linuxAndDarwinPortablePublic;
  module = ./_aos-init-provider;
  moduleDeps = [init-system aos-configuration-provider];
  phases = [
    {
      name = "install";
      script = ''mkdir -p "$out"'';
    }
  ];
  meta.description = "Initial process configuration prepared without mutating a live process";
  meta.license = "Apache-2.0";
}
