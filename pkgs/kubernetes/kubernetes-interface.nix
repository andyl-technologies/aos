##! Native module contracts for Kubernetes controllers and add-ons.
{
  lib,
  mkDerivation,
}:
mkDerivation {
  platformSupport = lib.packagePlatform.presets.linuxPublic;
  pname = "kubernetes-interface";
  version = "1";
  src = null;
  runtimeDeps = [];
  module = ./_kubernetes-interface;
  phases = [
    {
      name = "install";
      script = ''mkdir -p "$out/share/aos"'';
    }
  ];
  meta = {
    description = "Kubernetes and K3s native configuration contracts";
    license = "Apache-2.0";
  };
}
