##! lib/derivations/fetch-url-git.nix — Fixed-output URL and Git source fetchers.
{
  defaultSystem,
  builderPath,
  escapeShellArg,
  annotateFixedOutput,
}: let
  # ---------------------------------------------------------------------------
  # fetchurl
  # ---------------------------------------------------------------------------
  # fetchurl { url; hash; name; }   — single URL (backwards compatible)
  # fetchurl { urls; hash; name; }  — mirror list (preferred)
  #
  # Fixed-output derivation that downloads a file from a URL.
  # The hash ensures the download is reproducible.
  #
  # Accepts either `url` (string) or `urls` (list), following the nixpkgs
  # pattern.  Exactly one must be provided.  The full mirror list is exposed
  # as `.urls` on the result for CLI discovery.
  fetchurl = {
    url ? "",
    urls ? [],
    hash ? "",
    sha256 ? hash,
    name ?
      builtins.baseNameOf (
        if url != ""
        then url
        else builtins.head urls
      ),
    executable ? false,
    system ? defaultSystem,
    storeDir ? "/nix/store",
  }: let
    resolvedUrls =
      if urls != [] && url == ""
      then urls
      else if urls == [] && url != ""
      then [url]
      else throw "fetchurl requires either 'url' or 'urls' to be set, not both";
    drv = builtins.derivation {
      inherit name system;
      builder = "builtin:fetchurl";
      url = builtins.head resolvedUrls;
      urls = resolvedUrls;

      # Fixed-output derivation attributes
      outputHash = sha256;
      outputHashMode = "flat";
      outputHashAlgo = "sha256";

      # Nix needs network access for this derivation
      __impure = false; # Still a pure derivation (hash-verified)

      preferLocalBuild = true;

      # Make executable if requested
      inherit executable;
    };
  in
    (annotateFixedOutput drv {
      kind = "url";
      hashMode = "flat";
      sourceInputs = resolvedUrls;
      builderParameters = {inherit executable system;};
    })
    // {urls = resolvedUrls;};

  # ---------------------------------------------------------------------------
  # fetchgit
  # ---------------------------------------------------------------------------
  # fetchgit { url; rev; hash; ref?; fetchCommit?; sparsePaths?; sparsePatterns?; git?; caCertificates?; coreutils?; }
  #
  # Fixed-output derivation that clones a Git repository at a specific revision.
  # Sparse checkout avoids downloading excluded blobs, such as bundled JARs.
  fetchgit = {
    url,
    rev,
    hash ? "",
    sha256 ? hash,
    name ? "source",
    fetchSubmodules ? false,
    system ? defaultSystem,
    storeDir ? "/nix/store",
    deepClone ? false,
    fetchCommit ? false,
    leaveDotGit ? false,
    ref ? null,
    sparsePaths ? [],
    sparsePatterns ? [],
    git ? null,
    caCertificates ? null,
    coreutils ? null,
  }: let
    gitPath =
      if git == null
      then "${storeDir}/git-minimal"
      else builtins.toString git;
    coreutilsPath =
      if coreutils == null
      then "${storeDir}/coreutils"
      else builtins.toString coreutils;
    caCertificatesPath =
      if caCertificates == null
      then "${storeDir}/cacert"
      else builtins.toString caCertificates;
    sparseArguments = builtins.concatStringsSep " " (builtins.map escapeShellArg sparsePaths);
    sparsePatternArguments = builtins.concatStringsSep " " (builtins.map escapeShellArg sparsePatterns);

    drv = builtins.derivation {
      inherit name system;
      builder = builderPath;
      args = [
        "-c"
        ''
          set -euo pipefail
          export PATH="${gitPath}/bin:${coreutilsPath}/bin"
          export GIT_SSL_CAINFO="${caCertificatesPath}/etc/ssl/certs/ca-certificates.crt"

          ${
            if fetchCommit
            then ''
              git init "$out"
              git -C "$out" remote add origin "${url}"
              git -C "$out" fetch --depth 1 ${
                if sparsePaths == [] && sparsePatterns == []
                then ""
                else "--filter=blob:none"
              } origin "${rev}"
            ''
            else ''
              git clone ${
                if deepClone
                then ""
                else "--depth 1"
              } \
                ${
                if sparsePaths == [] && sparsePatterns == []
                then ""
                else "--filter=blob:none --sparse --no-checkout"
              } \
                ${
                if ref == null
                then ""
                else "--branch ${escapeShellArg ref}"
              } \
                ${
                if fetchSubmodules
                then "--recurse-submodules"
                else ""
              } \
                "${url}" "$out"
            ''
          }

          cd "$out"
          ${
            if sparsePatterns != []
            then ''printf '%s\n' ${sparsePatternArguments} | git sparse-checkout set --no-cone --stdin''
            else if sparsePaths != []
            then ''git sparse-checkout set -- ${sparseArguments}''
            else ""
          }
          git checkout "${
            if fetchCommit
            then "FETCH_HEAD"
            else rev
          }"
          test "$(git rev-parse HEAD)" = "${rev}"
          ${
            if fetchSubmodules
            then "git submodule update --init --recursive"
            else ""
          }
          ${
            if !leaveDotGit
            then "rm -rf .git"
            else ""
          }
        ''
      ];

      # Fixed-output derivation attributes
      outputHash = sha256;
      outputHashMode = "recursive";
      outputHashAlgo = "sha256";

      preferLocalBuild = true;
      inherit url rev;
    };
  in
    assert sparsePaths == [] || sparsePatterns == [];
    assert !fetchCommit || (ref == null && !deepClone);
      annotateFixedOutput drv {
        kind = "git";
        hashMode = "recursive";
        sourceInputs = [url];
        builderParameters =
          {
            inherit rev fetchSubmodules deepClone leaveDotGit ref sparsePaths system;
          }
          // (
            if sparsePatterns == []
            then {}
            else {inherit sparsePatterns;}
          );
      };

  # ---------------------------------------------------------------------------
  # fakeHash — placeholder hash for iterating on fixed-output derivations
  # ---------------------------------------------------------------------------
  fakeHash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
in {
  inherit fetchurl fetchgit fakeHash;
}
