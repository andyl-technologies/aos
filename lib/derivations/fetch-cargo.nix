##! lib/derivations/fetch-cargo.nix — Fixed-output Cargo dependency fetchers.
{
  defaultSystem,
  builderPath,
  annotateFixedOutput,
}: let
  # ---------------------------------------------------------------------------
  # fetchCargoDeps
  # ---------------------------------------------------------------------------
  # fetchCargoDeps { cargo; bootstrapTools; src; hash; sourceRoot?; cargoPatches?; }
  #
  # Fixed-output derivation that vendors Cargo dependencies via `cargo vendor`.
  #
  # gitDeps: list of { url, rev, crate, sourceArchive? } for git-sourced crates.
  #   A pinned fixed-output sourceArchive keeps restricted evaluation
  #   network-free. Entries without one retain the builtins.fetchGit fallback.
  fetchCargoDeps = {
    cargo,
    bootstrapTools,
    src,
    hash,
    sourceRoot ? null,
    cargoPatches ? [],
    extraLibPaths ? [],
    extraPaths ? [],
    gitDeps ? [],
    name ? "cargo-deps",
    system ? defaultSystem,
  }: let
    ldLibPath = builtins.concatStringsSep ":" (
      builtins.map (d: "${builtins.toString d}/lib") extraLibPaths
    );

    # Resolve each Git dependency to a fixed-output archive or a pure fetchGit
    # store path before the vendoring derivation runs.
    fetchedGitDeps =
      builtins.map (
        dep:
          dep
          // {
            fetched =
              if dep ? sourceArchive
              then dep.sourceArchive
              else
                builtins.fetchGit {
                  inherit (dep) url rev;
                };
          }
      )
      gitDeps;

    gitPrepareScript = builtins.concatStringsSep "\n" (
      builtins.map (dep:
        if dep ? sourceArchive
        then ''
          mkdir -p "$TMPDIR/git-deps/${dep.crate}"
          tar xf "${dep.fetched}" --strip-components=1 -C "$TMPDIR/git-deps/${dep.crate}"
        ''
        else "")
      fetchedGitDeps
    );

    # Shell commands to patch Cargo.toml so cargo vendor ignores git deps,
    # then copy git deps into the vendor output with .cargo-checksum.json
    gitPatchScript =
      if fetchedGitDeps == []
      then ""
      else
        builtins.concatStringsSep "\n" (
          [
            ''
              # Patch Cargo.toml to replace git deps with path deps (so cargo vendor succeeds)
              printf '\n' >> Cargo.toml
            ''
          ]
          ++ builtins.map (dep: let
            sourcePath =
              if dep ? sourceArchive
              then "$TMPDIR/git-deps/${dep.crate}"
              else builtins.toString dep.fetched;
          in ''
            printf '[patch."${dep.url}"]\n${dep.crate} = { path = "%s" }\n' "${sourcePath}" >> Cargo.toml
          '')
          fetchedGitDeps
        );

    # Shell commands to copy git deps into vendor output after cargo vendor
    gitCopyScript =
      if fetchedGitDeps == []
      then ""
      else
        builtins.concatStringsSep "\n" (
          builtins.map (dep:
            if dep ? sourceArchive
            then ''
              # Copy the prepared fixed-output source into the vendor tree.
              rm -rf "$out/${dep.crate}"
              cp -r "$TMPDIR/git-deps/${dep.crate}" "$out/${dep.crate}"
              chmod -R u+w "$out/${dep.crate}"
              printf '{"files":{},"package":null}' > "$out/${dep.crate}/.cargo-checksum.json"
            ''
            else ''
              # Copy ${dep.crate} from builtins.fetchGit into vendor dir.
              cp -r "${dep.fetched}" "$out/${dep.crate}"
              chmod -R u+w "$out/${dep.crate}"
              printf '{"files":{},"package":null}' > "$out/${dep.crate}/.cargo-checksum.json"
            '')
          fetchedGitDeps
        );
  in
    annotateFixedOutput (builtins.derivation {
      inherit name system;
      builder = builderPath;
      args = [
        "-c"
        ''
          set -eu
          export PATH="${cargo}/bin:${bootstrapTools}/bin${builtins.concatStringsSep "" (builtins.map (p: ":${builtins.toString p}/bin") extraPaths)}"
          ${
            if extraLibPaths != []
            then "export LD_LIBRARY_PATH=\"${ldLibPath}\""
            else ""
          }

          # Extract source into a clean subdirectory so ls -d */ works
          mkdir -p "$TMPDIR/src"
          cd "$TMPDIR/src"
          if [ -d "${src}" ]; then
            cp -r "${src}" source
          else
            tar xf "${src}"
          fi
          cd ${
            if sourceRoot != null
            then sourceRoot
            else "$(ls -d */)"
          }

          # Set up Cargo home (after extraction so dir doesn't interfere)
          export CARGO_HOME="$TMPDIR/cargo-home"
          mkdir -p "$CARGO_HOME"

          # Apply cargo patches if any
          ${builtins.concatStringsSep "\n" (builtins.map (p: "patch -p1 < ${p}") cargoPatches)}

          ${gitPrepareScript}

          ${gitPatchScript}

          # Vendor crates-io dependencies
          cargo vendor ${
            if fetchedGitDeps == []
            then "--locked "
            else ""
          }"$out"

          ${gitCopyScript}
        ''
      ];

      # Fixed-output derivation attributes
      outputHash = hash;
      outputHashMode = "recursive";
      outputHashAlgo = "sha256";

      preferLocalBuild = true;
    }) {
      kind = "cargo-deps";
      hashMode = "recursive";
      sourceInputs = [builtins.toString src];
      builderParameters = {
        sourceRoot =
          if sourceRoot == null
          then "<auto>"
          else sourceRoot;
        patches = builtins.map builtins.toString cargoPatches;
        gitDependencies =
          builtins.map (dep: {
            inherit (dep) url rev crate;
            sourceArchive =
              if dep ? sourceArchive
              then builtins.toString dep.sourceArchive
              else "<builtins.fetchGit>";
          })
          gitDeps;
        cargo = builtins.toString cargo;
        inherit system;
      };
    };

  # ---------------------------------------------------------------------------
  # fetchCargoVendor
  # ---------------------------------------------------------------------------
  # fetchCargoVendor { cargo; python3; git; caCertificates; bootstrapTools;
  #                    src; hash; sourceRoot?; cargoPatches?; }
  #
  # Lockfile-driven Cargo vendoring (ported from nixpkgs's fetchCargoVendor /
  # fetch-cargo-vendor-util-v2 design). Two stages:
  #
  #   1. vendorStaging (FOD, content-hashed): reads Cargo.lock and downloads
  #      every crates.io tarball + clones every git source at its exact sha.
  #      Output layout: { Cargo.lock, tarballs/<crate>-<ver>.tar.gz,
  #                       git/<sha>/<repo contents> }.
  #
  #   2. final vendor (regular derivation): walks the lockfile again, locates
  #      each git-sourced crate inside its tree by running `cargo metadata`
  #      to match crate name, copies the crate's subtree, resolves workspace
  #      inheritance via replace-workspace-values.py, and writes
  #      .cargo/config.toml with @vendor@ placeholders.
  #
  # The build-time consumer (cargoPhases) substitutes @vendor@ with the
  # absolute store path before invoking cargo.
  #
  # Unlike fetchCargoDeps, no manual gitDeps list is needed — git sources
  # (including monorepo crates) are discovered from Cargo.lock automatically.
  fetchCargoVendor = {
    cargo,
    python3,
    git,
    caCertificates,
    bootstrapTools,
    src,
    hash,
    sourceRoot ? null,
    cargoPatches ? [],
    extraLibPaths ? [],
    extraPaths ? [],
    name ? "cargo-vendor",
    system ? defaultSystem,
  }: let
    utilDir = ../cargo-vendor;
    ldLibPath = builtins.concatStringsSep ":" (
      builtins.map (d: "${builtins.toString d}/lib") extraLibPaths
    );

    # Stage 1: fetch all crates.io tarballs and clone all git sources.
    vendorStaging = builtins.derivation {
      name = "${name}-staging";
      inherit system;
      builder = builderPath;
      args = [
        "-c"
        ''
          set -euo pipefail
          export PATH="${cargo}/bin:${python3}/bin:${git}/bin:${bootstrapTools}/bin${builtins.concatStringsSep "" (builtins.map (p: ":${builtins.toString p}/bin") extraPaths)}"
          export GIT_SSL_CAINFO="${caCertificates}/etc/ssl/certs/ca-certificates.crt"
          export SSL_CERT_FILE="$GIT_SSL_CAINFO"
          ${
            if extraLibPaths != []
            then "export LD_LIBRARY_PATH=\"${ldLibPath}\""
            else ""
          }

          mkdir -p "$TMPDIR/src"
          cd "$TMPDIR/src"
          if [ -d "${src}" ]; then
            cp -r "${src}" source
          else
            tar xf "${src}"
          fi
          cd ${
            if sourceRoot != null
            then sourceRoot
            else "$(ls -d */)"
          }

          ${builtins.concatStringsSep "\n" (builtins.map (p: "patch -p1 < ${p}") cargoPatches)}

          python3 ${utilDir}/fetch-cargo-vendor-util.py \
            create-vendor-staging Cargo.lock "$out"
        ''
      ];

      outputHash = hash;
      outputHashMode = "recursive";
      outputHashAlgo = "sha256";

      preferLocalBuild = true;
    };
  in
    # Stage 2: pure transformation of staging into cargo vendor layout.
    annotateFixedOutput (builtins.derivation {
      inherit name system;
      builder = builderPath;
      args = [
        "-c"
        ''
          set -euo pipefail
          export PATH="${cargo}/bin:${python3}/bin:${bootstrapTools}/bin${builtins.concatStringsSep "" (builtins.map (p: ":${builtins.toString p}/bin") extraPaths)}"
          python3 ${utilDir}/fetch-cargo-vendor-util.py \
            create-vendor "${vendorStaging}" "$out"
        ''
      ];

      preferLocalBuild = true;
    }) {
      kind = "cargo-vendor";
      inherit hash;
      hashMode = "recursive";
      sourceInputs = [builtins.toString src];
      outputDerivation = vendorStaging.drvPath;
      builderParameters = {
        sourceRoot =
          if sourceRoot == null
          then "<auto>"
          else sourceRoot;
        patches = builtins.map builtins.toString cargoPatches;
        cargo = builtins.toString cargo;
        inherit system;
      };
    };
  # ---------------------------------------------------------------------------
  # fetchGoModules
in {
  inherit fetchCargoDeps fetchCargoVendor;
}
