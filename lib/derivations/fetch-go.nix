##! lib/derivations/fetch-go.nix — Fixed-output Go module fetcher.
{
  defaultSystem,
  builderPath,
  annotateFixedOutput,
}: let
  # ---------------------------------------------------------------------------
  # fetchGoModules { go; bootstrapTools; src; hash; sourceRoot?; }
  #
  # Fixed-output derivation that downloads Go module dependencies.
  fetchGoModules = {
    go,
    bootstrapTools,
    src,
    hash,
    sourceRoot ? null,
    name ? "go-modules",
    system ? defaultSystem,
    extraPaths ? [],
  }:
    annotateFixedOutput (builtins.derivation {
      inherit name system;
      builder = builderPath;
      args = [
        "-c"
        ''
          set -eu
          export PATH="${go}/bin:${bootstrapTools}/bin${builtins.concatStringsSep "" (builtins.map (p: ":${p}/bin") extraPaths)}"
          export GOPROXY="https://proxy.golang.org,direct"
          export GONOSUMDB="*"
          export GONOSUMCHECK="*"

          # Extract source into a clean subdirectory so ls -d */ works
          mkdir -p "$TMPDIR/src"
          cd "$TMPDIR/src"
          tar xf "${src}" || cp -r "${src}" source
          srcdir="${
            if sourceRoot != null
            then sourceRoot
            else "$(ls -d */ 2>/dev/null | head -1)"
          }"
          cd "$srcdir"

          # Set up Go environment (after extraction so dirs don't interfere)
          export GOPATH="$TMPDIR/gopath"
          export GOCACHE="$TMPDIR/go-cache"
          mkdir -p "$GOPATH" "$GOCACHE"

          # Download all Go module dependencies
          go mod download -x all

          # Copy downloaded modules to output
          mkdir -p "$out"
          cp -r "$GOPATH"/* "$out/" 2>/dev/null || true
        ''
      ];

      # Fixed-output derivation attributes
      outputHash = hash;
      outputHashMode = "recursive";
      outputHashAlgo = "sha256";

      preferLocalBuild = true;
    }) {
      kind = "go-modules";
      hashMode = "recursive";
      sourceInputs = [builtins.toString src];
      builderParameters = {
        sourceRoot =
          if sourceRoot == null
          then "<auto>"
          else sourceRoot;
        go = builtins.toString go;
        inherit system;
      };
    };
  # ---------------------------------------------------------------------------
in
  fetchGoModules
