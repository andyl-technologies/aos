##! Test-only service used to exercise system generation reconciliation.
{
  lib,
  service-management,
  nftables,
  aos-kernel-tunable-provider,
  mkDerivation,
  bash,
  coreutils,
}:
mkDerivation {
  platformSupport = lib.packagePlatform.presets.linuxBuildInput;
  pname = "upgrade-transition-fixture";
  version = "0";
  src = null;

  runtimeDeps = [
    bash
    coreutils
  ];

  phases = [
    {
      name = "install";
      script = ''
        mkdir -p "$out/bin"

        cat > "$out/bin/upgrade-transition-start" <<'SH'
        #!${bash}/bin/bash
        exit 0
        SH

        cat > "$out/bin/upgrade-transition-stop" <<'SH'
        #!${bash}/bin/bash
        exec ${coreutils}/bin/touch /run/removed-stop-ran
        SH

        chmod +x "$out/bin/upgrade-transition-start" \
          "$out/bin/upgrade-transition-stop"
      '';
    }
  ];

  moduleDeps = [service-management nftables aos-kernel-tunable-provider];
  module = ./_upgrade-transition-fixture;

  meta = {
    description = "Test-only service for AOS generation reconciliation";
    license = "Apache-2.0";
  };
}
