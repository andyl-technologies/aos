##! Package-owned OCI container and native deployment artifact backend.
{
  lib,
  mkDerivation,
}:
mkDerivation {
  platformSupport = lib.packagePlatform.presets.linuxBuildInput;
  pname = "aos-oci-backend";
  version = "1";
  src = null;
  runtimeDeps = [];
  module = ./_aos-oci-backend;

  phases = [
    {
      name = "install";
      script = ''
        mkdir -p "$out/share/aos"
        printf '%s\n' 'package-owned OCI artifact backend' > "$out/share/aos/backend"
      '';
    }
  ];

  meta = {
    description = "Package-owned OCI container and native deployment artifact backend";
    license = "Apache-2.0";
  };
}
