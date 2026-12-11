##! Verifies markdown links, heading anchors, and backticked repository paths.
##!
##! Scans `docs/` plus top-level repository guides (`README.md`,
##! `CONTRIBUTING.md`, `SECURITY.md`, `AGENTS.md`) to fail closed when a
##! relative link, `#anchor` fragment, or literal backticked repository path
##! drifts out of sync with the tree.
{
  pkgs,
  lib,
}: let
  source = import ./_repo-source.nix {inherit lib;};
in
  pkgs.mkDerivation {
    pname = "aos-docs-links-and-paths-check";
    version = "0";
    src = null;

    buildDeps = [pkgs.coreutils pkgs.python3];

    phases = [
      {
        name = "check";
        script = ''
          python3 ${./_check-links-and-paths.py} ${source}

          mkdir -p "$out"
          echo PASS > "$out/result"
        '';
      }
    ];
  }
