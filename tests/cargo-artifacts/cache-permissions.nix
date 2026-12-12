##! Exercises shared Cargo target repair without changing vendor files or freshness.
{pkgs}: let
  phaseTemplates = import ../../stdenv/phases.nix;
  vendor = pkgs.runCommand "cargo-cache-permissions-vendor" {} ''
    mkdir -p "$out"
  '';
  configure = builtins.head (builtins.filter (phase: phase.name == "configure")
    (phaseTemplates.cargoPhases {
      cargoDeps = vendor;
      cargoSourceId = "cache-permissions-fixture";
      cargoCacheLock = pkgs.util-linux;
      doCheck = false;
    }));
in
  pkgs.mkDerivation {
    pname = "cargo-cache-permissions-check";
    version = "1";
    src = null;
    phases = [
      {
        name = "check";
        script =
          ''
            run_cargo_configure() {
            ${configure.script}
            }
          ''
          + builtins.readFile ./_cache-permissions.sh;
      }
    ];
  }
