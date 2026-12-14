##! tests/containers/phase0.nix — Executable OCI container contract checks.
##!
##! Freezes the first layer byte vector, proves the selected container package
##! roots are independently available, and exercises the daemonless Nix-store
##! initialization and baked-root retention contract used by the `aos` image.
{
  pkgs,
  lib,
  bakedRoots,
}: let
  archive = pkgs.ociTools.common;
  expectedRootCount = builtins.length bakedRoots;
  bakedRootList = builtins.concatStringsSep "\n" (map builtins.toString bakedRoots);
  closureInfo = lib.build.closureInfo {inherit pkgs;} {
    rootPaths = bakedRoots;
    pname = "aos-container-phase0-closure-info";
  };
in
  assert builtins.elem pkgs.aos bakedRoots;
    pkgs.mkDerivation {
      pname = "aos-container-phase0-contract";
      version = "1";
      src = null;

      buildDeps = [
        pkgs.aos
        pkgs.coreutils
        pkgs.diffutils
        pkgs.findutils
        pkgs.gzip
        pkgs.jq
        pkgs.nix
        pkgs.tar
        closureInfo
      ];

      BAKED_ROOTS = bakedRootList;
      EXPECTED_ROOT_COUNT = toString expectedRootCount;

      dontStrip = true;
      dontNukeRefs = true;

      phases = [
        {
          name = "check";
          script =
            ''
              AOS_PKG=${lib.escapeShellArg (builtins.toString pkgs.aos)}
              AOS_BIN="${pkgs.aos}/bin/aos"
              APM_BIN="${pkgs.aos.apm}/bin/apm"
              APR_BIN="${pkgs.aos.apr}/bin/apr"
              CLOSURE_INFO="${closureInfo}"
              ${archive.archiveScript}
            ''
            + builtins.readFile ./_phase0.bash;
        }
      ];

      meta.description = "Executable Phase-0 contracts for AOS OCI containers";
    }
