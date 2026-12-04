##! Native interface for package-owned runtime test specifications.
{
  lib,
  mkDerivation,
}:
mkDerivation {
  platformSupport = lib.packagePlatform.presets.linuxAndDarwinPortablePublic;
  pname = "aos-runtime-checks";
  version = "1";
  module = ./_aos-runtime-checks;
  phases = [
    {
      name = "install";
      script = ''
        mkdir -p "$out"
      '';
    }
  ];
  meta.description = "Typed runtime VM check specifications";
  meta.license = "Apache-2.0";
}
