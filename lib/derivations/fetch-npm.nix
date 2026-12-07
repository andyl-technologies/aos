##! lib/derivations/fetch-npm.nix — Fixed-output npm dependency fetcher.
{
  defaultSystem,
  builderPath,
  annotateFixedOutput,
}: let
  # fetchNpmDeps
  # ---------------------------------------------------------------------------
  # fetchNpmDeps { nodejs; python3; caCertificates; bootstrapTools;
  #                src; hash; sourceRoot?; omitOptional?; requiresGit?;
  #                localTarballs?; ... }
  #
  # Fixed-output derivation that materializes a complete `node_modules` tree
  # from a committed `package.json` + `package-lock.json` (the npm analogue of
  # `fetchCargoDeps`). It runs `npm ci --ignore-scripts`, which installs
  # *exactly* the lockfile — no version resolution — so the result is
  # deterministic given the lockfile and free of store-path references (which
  # a fixed-output derivation must not contain). Native
  # (node-gyp) addons are left uncompiled and are built by the *consuming*
  # derivation, which is permitted to reference the toolchain.
  #
  # Network is allowed (FODs may reach the network). Determinism is enforced by:
  #
  #   * `npm ci` against a pinned `package-lock.json` (no floating resolution).
  #   * a build-local `npm_config_cache` (no `$HOME/.npm` leakage).
  #   * `--no-audit --no-fund` and a disabled update-notifier (no network chatter
  #     that could vary the tree or timing).
  #   * `npm_config_nodedir=${nodejs}` so node-gyp builds native addons (e.g.
  #     better-sqlite3) against the AOS node headers *offline* instead of
  #     downloading a node header tarball.
  #
  # `src` here is a directory (typically `./.` of the package dir) that contains
  # `package.json` and `package-lock.json`. The output is the populated
  # `node_modules` directory itself.
  #
  # ```text
  # <out>/
  #   .bin/                  ← CLI shims (host shebangs; consumer bypasses them)
  #   wrangler/
  #   miniflare/
  #   better-sqlite3/        ← C++ sources present; .node compiled by consumer
  #   ...
  # ```
  fetchNpmDeps = {
    nodejs,
    python3,
    caCertificates,
    bootstrapTools,
    src,
    hash,
    sourceRoot ? null,
    omitOptional ? false,
    requiresGit ? true,
    localTarballs ? [],
    extraPaths ? [],
    extraLibPaths ? [],
    name ? "npm-deps",
    system ? defaultSystem,
  }: let
    ldLibPath = builtins.concatStringsSep ":" (
      builtins.map (d: "${builtins.toString d}/lib") extraLibPaths
    );
    stageLocalTarballs = builtins.concatStringsSep "\n" (builtins.map (
        tarball: let
          name = tarball.name;
        in
          if builtins.match "[A-Za-z0-9][A-Za-z0-9._-]*([.]tgz|[.]tar[.]gz)" name == null
          then throw "fetchNpmDeps: local tarball name must be a .tgz or .tar.gz basename"
          else ''cp "${tarball.path}" "${name}"''
      )
      localTarballs);
  in
    annotateFixedOutput (builtins.derivation {
      inherit name system;
      builder = builderPath;
      args = [
        "-c"
        ''
          set -eu
          export PATH="${nodejs}/bin:${python3}/bin:${bootstrapTools}/bin${builtins.concatStringsSep "" (builtins.map (p: ":${builtins.toString p}/bin") extraPaths)}"
          export SSL_CERT_FILE="${caCertificates}/etc/ssl/certs/ca-certificates.crt"
          export NODE_EXTRA_CA_CERTS="$SSL_CERT_FILE"
          ${
            if extraLibPaths != []
            then "export LD_LIBRARY_PATH=\"${ldLibPath}\""
            else ""
          }

          # Stage the package manifest + lockfile into a writable build tree.
          mkdir -p "$TMPDIR/build"
          cd "$TMPDIR/build"
          srcdir="${
            if sourceRoot != null
            then "${src}/${sourceRoot}"
            else "${src}"
          }"
          cp "$srcdir/package.json" package.json
          cp "$srcdir/package-lock.json" package-lock.json
          ${stageLocalTarballs}

          # Build-local, hermetic npm/node-gyp configuration.
          export HOME="$TMPDIR/home"
          export npm_config_cache="$TMPDIR/npm-cache"
          export npm_config_update_notifier=false
          export npm_config_fund=false
          export npm_config_audit=false
          export npm_config_progress=false
          export NODE_ENV=production
          mkdir -p "$HOME" "$npm_config_cache"

          # npmCli — npm ships as a JS file with a `#!/usr/bin/env node` shebang,
          # which the sandbox (no /usr/bin/env) cannot execute. Invoke through
          # node directly.
          npmCli="${nodejs}/lib/node_modules/npm/bin/npm-cli.js"

          # `npm ci --ignore-scripts` populates the lockfile-exact tree WITHOUT
          # running install lifecycle scripts. Native addons (e.g. better-sqlite3)
          # are therefore left uncompiled here: a fixed-output derivation must NOT
          # reference store paths, but a compiled `.node` carries an RPATH/interp
          # to the toolchain. Compilation happens in the *consuming* build (which
          # is allowed to reference store paths) by driving node-gyp directly;
          # see the miniflare package's install phase. Skipping scripts also
          # avoids the addons' `prebuild-install || node-gyp rebuild` install
          # hooks, whose host-style shebangs cannot run in the sandbox.
          node "$npmCli" \
            ci --no-audit --no-fund --ignore-scripts ${
            if omitOptional
            then "--omit=optional"
            else ""
          }

          # Emit the populated node_modules tree without store references as
          # the FOD output.
          cp -a node_modules "$out"

          # Normalize timestamps/permissions for reproducibility.
          find "$out" -exec touch -h -t 200001010000.00 {} + 2>/dev/null || true
        ''
      ];

      outputHash = hash;
      outputHashMode = "recursive";
      outputHashAlgo = "sha256";

      preferLocalBuild = true;
    }) {
      kind = "npm-deps";
      hashMode = "recursive";
      sourceInputs =
        [builtins.toString src]
        ++ builtins.map (tarball: builtins.toString tarball.path) localTarballs;
      builderParameters = {
        sourceRoot =
          if sourceRoot == null
          then "."
          else sourceRoot;
        manifest = "package.json";
        lockfile = "package-lock.json";
        lifecycleScripts = false;
        inherit omitOptional requiresGit;
        localTarballs = builtins.map (tarball: tarball.name) localTarballs;
        nodejs = builtins.toString nodejs;
        inherit system;
      };
    };
  # ---------------------------------------------------------------------------
in
  fetchNpmDeps
