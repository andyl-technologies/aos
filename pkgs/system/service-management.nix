##! Native manager-neutral service interface and shared service configuration.
{
  lib,
  mkDerivation,
}:
mkDerivation {
  platformSupport = lib.packagePlatform.presets.linuxAndDarwinPortablePublic;
  pname = "service-management";
  version = "1";
  module = ./_service-management;
  phases = [
    {
      name = "install";
      script = ''
        mkdir -p "$out"
      '';
    }
  ];
  meta.description = "Typed service lifecycle contracts and domain configuration";
  meta.license = "Apache-2.0";
}
