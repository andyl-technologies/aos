{
  lib,
  includeIntegrationInputs ? false,
  selectedCrates ? null,
  extraPaths ? [],
}: let
  repoRoot = ../../..;
  repoRootString = toString repoRoot;
  cratesRoot = "${repoRootString}/crates";
  selectedCrateInput = pathString:
    pathString
    == cratesRoot
    || pathString == "${cratesRoot}/Cargo.toml"
    || pathString == "${cratesRoot}/Cargo.lock"
    # Integration suites need the workspace runner profile. Small provider
    # slices use the runner defaults without unrelated package-specific rules.
    || (includeIntegrationInputs
      && (pathString
        == "${cratesRoot}/.config"
        || lib.hasPrefix "${cratesRoot}/.config/" pathString))
    || builtins.any
    (crate: let
      selectedPath = "${cratesRoot}/${crate}";
    in
      pathString
      == selectedPath
      || lib.hasPrefix "${selectedPath}/" pathString
      # Nested workspace members need every ancestor retained for traversal.
      || lib.hasPrefix "${pathString}/" selectedPath)
    selectedCrates;
  extraInput = pathString:
    builtins.any (relative: let
      selectedPath = "${repoRootString}/${relative}";
    in
      pathString
      == selectedPath
      || lib.hasPrefix "${selectedPath}/" pathString
      || lib.hasPrefix "${pathString}/" selectedPath)
    extraPaths;
in
  builtins.path {
    path = repoRoot;
    name = "aos-workspace-src";
    filter = path: type: let
      pathString = toString path;
      base = baseNameOf path;
      daemonRunState = "${cratesRoot}/crucible/crucible-daemon/run-state";
      generatedDir =
        type
        == "directory"
        && (
          base
          == ".git"
          || base == ".direnv"
          || base == ".worktrees"
          || base == "__pycache__"
          || lib.hasPrefix ".tmp" base
          || base == "result"
          || lib.hasPrefix "result-" base
          || base == "target"
          || lib.hasPrefix "target-" base
        );
      # Cargo builds need the workspace, JSON fixtures included by Rust tests,
      # and API manifests consumed by build scripts. Nix-only test edits must
      # not rebuild every Rust provider.
      workspaceInput =
        pathString
        == repoRootString
        || (
          if selectedCrates == null
          then lib.hasPrefix cratesRoot pathString
          else selectedCrateInput pathString
        )
        || extraInput pathString
        || (selectedCrates == null && (pathString == "${repoRootString}/api" || lib.hasPrefix "${repoRootString}/api/proto" pathString))
        || pathString == "${repoRootString}/tests"
        || pathString == "${repoRootString}/tests/abilities"
        || pathString == "${repoRootString}/tests/abilities/fixtures"
        || lib.hasPrefix "${repoRootString}/tests/abilities/fixtures/" pathString
        || pathString == "${repoRootString}/formal"
        || pathString == "${repoRootString}/formal/hub"
        || pathString == "${repoRootString}/formal/hub/vectors"
        || lib.hasPrefix "${repoRootString}/formal/hub/vectors/" pathString
        || pathString == "${repoRootString}/formal/sandbox"
        || pathString == "${repoRootString}/formal/sandbox/vectors"
        || lib.hasPrefix "${repoRootString}/formal/sandbox/vectors/" pathString;
      # The aos integration-test package evaluates repository Nix modules and
      # must retain their exact source alongside the Cargo workspace.
      integrationInput =
        lib.hasPrefix "${repoRootString}/lib" pathString
        || lib.hasPrefix "${repoRootString}/modules" pathString
        || lib.hasPrefix "${repoRootString}/pkgs" pathString
        || lib.hasPrefix "${repoRootString}/qualification" pathString
        || lib.hasPrefix "${repoRootString}/stdenv" pathString
        || lib.hasPrefix "${repoRootString}/systems" pathString
        || pathString == "${repoRootString}/tests"
        # Native API tests use disposable TLS fixtures and their trust roots.
        || pathString == "${repoRootString}/tests/fixtures"
        || pathString == "${repoRootString}/tests/fixtures/hub-hybrid-fleet-ca.crt"
        || pathString == "${repoRootString}/tests/fixtures/hub-hybrid-fleet-server.crt"
        || pathString == "${repoRootString}/tests/fixtures/hub-hybrid-fleet-server.key"
        || pathString == "${repoRootString}/tests/fixtures/hub-hybrid-fleet-s3-ca.crt"
        || pathString == "${repoRootString}/tests/fixtures/hub-hybrid-fleet-s3.crt"
        || pathString == "${repoRootString}/tests/fixtures/hub-hybrid-fleet-s3.key"
        || lib.hasPrefix "${repoRootString}/tests/abilities" pathString
        || lib.hasPrefix "${repoRootString}/tests/build" pathString
        || lib.hasPrefix "${repoRootString}/tests/fleet" pathString
        || lib.hasPrefix "${repoRootString}/tests/qualification" pathString
        || lib.hasPrefix "${repoRootString}/tests/vm" pathString
        || pathString == "${repoRootString}/tests/native"
        || pathString == "${repoRootString}/tests/native/hub-settings.py"
        || pathString == "${repoRootString}/default.nix"
        || pathString == "${repoRootString}/flake.nix"
        || pathString == "${repoRootString}/justfile";
    in
      !generatedDir
      && pathString != daemonRunState
      && !lib.hasPrefix "${daemonRunState}/" pathString
      && (workspaceInput || (includeIntegrationInputs && integrationInput));
  }
