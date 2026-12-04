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
  repoRoot = ../..;
  repoRootString = toString repoRoot;

  # Mirror the source filter in `design-record-references.nix` so working-tree
  # evaluations scan the same repository content as a clean checkout.
  ignoredNames = [
    ".git"
    ".direnv"
    ".worktrees"
    ".wrangler"
    ".crucible"
    ".aos-hub"
    ".aos-doc-cache.json"
    "__pycache__"
    "result"
  ];
  ignoredPaths = [
    ".claude"
    "output"
    "mirror"
    "crates/target"
  ];

  isIgnored = path: type: let
    base = baseNameOf path;
    relative = lib.removePrefix "${repoRootString}/" (toString path);
  in
    builtins.elem base ignoredNames
    || lib.hasPrefix "result-" base
    || lib.hasSuffix ".pyc" base
    || (type == "directory" && (base == "target" || lib.hasPrefix "target-" base))
    || builtins.elem relative ignoredPaths;

  source = builtins.path {
    path = repoRoot;
    name = "aos-docs-links-and-paths-source";
    filter = path: type: !(isIgnored path type);
  };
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
