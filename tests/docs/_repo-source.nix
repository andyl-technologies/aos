##! Filtered repository source tree shared by documentation checks.
##!
##! Excludes version-control metadata, agent checkouts, and build or runtime
##! state so working-tree evaluations scan the same repository content as a
##! clean checkout.
{
  lib,
  name ? "aos-docs-repo-source",
}: let
  repoRoot = ../..;
  repoRootString = toString repoRoot;

  # Version-control metadata, agent checkouts, and build or runtime state are
  # not repository content. The names mirror `.gitignore`, so a working-tree
  # evaluation scans the same files as the flake's Git-filtered source.
  ignoredNames = [
    ".git"
    ".direnv"
    ".worktrees"
    ".wrangler"
    ".lake"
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
in
  builtins.path {
    path = repoRoot;
    inherit name;
    filter = path: type: !(isIgnored path type);
  }
