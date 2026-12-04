##! lib/derivations/fetch-bazel.nix — Fixed-output Bazel external dependency fetcher.
{
  defaultSystem,
  builderPath,
  annotateFixedOutput,
}: let
  # fetchBazelDeps
  # ---------------------------------------------------------------------------
  # fetchBazelDeps { bazel; jdk; src; hash; tools; ... }
  #
  # Fixed-output derivation that fetches all Bazel external dependencies via
  # `bazel build --nobuild`. Produces a directory containing the external/
  # subtree with store paths scrubbed for reproducibility.
  #
  # The two-phase pattern (fetchBazelDeps + bazelPhases) mirrors nixpkgs's
  # buildBazelPackage: the FOD downloads deps with network access, then the
  # build phase patchelfs ELFs and builds offline.
  fetchBazelDeps = {
    bazel,
    jdk,
    src,
    hash,
    tools ? [],
    bootstrapTools,
    caCertificates,
    # Source patching script (shared with build phase)
    postPatch ? "",
    # Additional patches for fetch phase only (e.g. bootstrap=True)
    fetchPostPatch ? "",
    # Target for `bazel build --nobuild`
    bazelTarget,
    # Common bazel flags (used in both fetch and build)
    bazelFlags ? [],
    # Fetch-specific flags
    bazelFetchFlags ? [],
    # Environment variables to set
    env ? {},
    # Store path scrubbing: { storePath = "placeholder"; }
    scrubMap ? {},
    # Extra cleanup after fetch
    postFetch ? "",
    name ? "bazel-deps",
    system ? defaultSystem,
    # Built-in repos to remove (Bazel recreates them)
    removeRepos ? [
      "bazel_tools"
      "embedded_jdk"
      "local_config_cc"
      "local_jdk"
    ],
    # Whether to populate repository_cache via empty workspace sync
    populateBCR ? true,
    captureModuleLock ? false,
  }: let
    toolsPath = builtins.concatStringsSep ":" (
      builtins.map (d: "${builtins.toString d}/bin") tools
    );
    flagsStr = builtins.concatStringsSep " " bazelFlags;
    fetchFlagsStr = builtins.concatStringsSep " " bazelFetchFlags;
    envExports = builtins.concatStringsSep "\n" (
      builtins.attrValues (
        builtins.mapAttrs (k: v: "export ${k}=\"${builtins.toString v}\"") env
      )
    );
    scrubSedArgs = builtins.concatStringsSep " " (
      builtins.attrValues (
        builtins.mapAttrs (
          path: placeholder: "-e 's|${path}|${placeholder}|g'"
        )
        scrubMap
      )
    );
    scrubMatchArgs = builtins.concatStringsSep " " (
      map (path: "-e '${path}'") (builtins.attrNames scrubMap)
    );
    padPlaceholder = path: placeholder: let
      padding = builtins.stringLength path - builtins.stringLength placeholder;
    in
      if padding < 0
      then throw "fetchBazelDeps: scrub placeholder '${placeholder}' is longer than '${path}'"
      else placeholder + builtins.concatStringsSep "" (builtins.genList (_: "_") padding);
    binaryScrubSedArgs = builtins.concatStringsSep " " (
      builtins.attrValues (
        builtins.mapAttrs (
          path: placeholder: "-e 's|${path}|${padPlaceholder path placeholder}|g'"
        )
        scrubMap
      )
    );
    scrubFiles = name: sedArgs:
      builtins.toFile name ''
        set -eu

        scratch="$(mktemp "$TMPDIR/${name}.XXXXXX")"
        active_file=
        active_mode=
        cleanup() {
          if [ -n "$active_file" ] && [ -e "$active_file" ]; then
            chmod "$active_mode" "$active_file" 2>/dev/null || true
          fi
          rm -f "$scratch"
        }
        trap cleanup EXIT
        trap 'exit 1' HUP INT TERM

        for file do
          active_file="$file"
          active_mode="$(stat -c '%a' "$file")"
          sed ${sedArgs} "$file" > "$scratch"
          chmod u+w "$file"
          cat "$scratch" > "$file"
          chmod "$active_mode" "$file"
          active_file=
          active_mode=
        done
      '';
    scrubTextFiles = scrubFiles "scrub-bazel-text" scrubSedArgs;
    scrubBinaryFiles = scrubFiles "scrub-bazel-binary" binaryScrubSedArgs;
    removeReposCmds = builtins.concatStringsSep "\n" (
      builtins.map (
        repo: "rm -rf \"$bazelOut/external/${repo}\" \"$bazelOut/external/@${repo}.marker\""
      )
      removeRepos
    );
  in
    annotateFixedOutput (builtins.derivation {
      inherit name system;
      builder = builderPath;
      args = [
        "-c"
        ''
          set -eu
          export PATH="${toolsPath}:${jdk}/bin:${bazel}/bin"
          export HOME="$TMPDIR/home"
          mkdir -p "$HOME"
          export JAVA_HOME="${jdk}"
          export SSL_CERT_FILE="${caCertificates}/etc/ssl/certs/ca-certificates.crt"

          # Set up Rust linker flags so build scripts get the correct dynamic linker
          INTERP=$(cat "${bootstrapTools}/nix-support/dynamic-linker")
          BT_LIB=$(dirname "$INTERP")
          mkdir -p "$TMPDIR/rust-link-libs"
          for compat_lib in util:1 rt:1 dl:2 pthread:0; do
            compat_name="''${compat_lib%%:*}"
            compat_soname="''${compat_lib##*:}"
            if [ -e "$BT_LIB/lib$compat_name.so.$compat_soname" ]; then
              ln -sf "$BT_LIB/lib$compat_name.so.$compat_soname" "$TMPDIR/rust-link-libs/lib$compat_name.so"
            fi
          done
          export CARGO_BUILD_RUSTFLAGS="-Lnative=$TMPDIR/rust-link-libs -Lnative=$BT_LIB -C link-arg=-Wl,-dynamic-linker,$INTERP -C link-arg=-Wl,-rpath,$BT_LIB"

          ${envExports}

          bazelOut="$TMPDIR/output"
          bazelUserRoot="$TMPDIR/tmp"

          # Extract source
          mkdir -p "$TMPDIR/src"
          cd "$TMPDIR/src"
          tar xf "${src}" 2>/dev/null || unzip -q "${src}" 2>/dev/null || { echo "Cannot extract source"; exit 1; }
          ndirs=$(ls -d */ 2>/dev/null | wc -l)
          if [ "$ndirs" -eq 1 ]; then cd "$(ls -d */)"; fi
          SRCDIR="$(pwd)"

          # Apply shared patches
          ${postPatch}

          # Apply fetch-specific patches
          ${fetchPostPatch}

          # Set up repository cache
          mkdir -p "$bazelOut/external/repository_cache"
          echo 'common --repository_cache="'"$bazelOut"'/external/repository_cache"' >> .bazelrc

          ${
            if populateBCR
            then ''
              # Populate repository_cache with built-in repo data
              mkdir -p "$TMPDIR/empty"
              cd "$TMPDIR/empty"
              touch MODULE.bazel WORKSPACE
              bazel --batch --output_user_root="$bazelUserRoot" \
                --server_javabase="${jdk}" \
                sync --noenable_bzlmod \
                --repository_cache="$bazelOut/external/repository_cache" \
                --curses=no 2>&1 || true
              cd "$SRCDIR"
            ''
            else ""
          }

          # Fetch dependencies via build --nobuild
          BAZEL_USE_CPP_ONLY_TOOLCHAIN=1 \
          USER=nix \
          bazel --batch \
            --output_base="$bazelOut" \
            --output_user_root="$bazelUserRoot" \
            --server_javabase="${jdk}" \
            build --nobuild \
            --curses=no \
            --loading_phase_threads=1 \
            ${flagsStr} \
            ${fetchFlagsStr} \
            ${bazelTarget}

          # Preserve registry digests resolved by Bzlmod. Offline analysis
          # needs them to find registry files in the content-addressed cache.
          ${
            if captureModuleLock
            then ''
              if [ -f MODULE.bazel.lock ]; then
                cp MODULE.bazel.lock "$bazelOut/external/aos-module-lock.json"
              fi
            ''
            else ""
          }

          # --- Standard cleanup ---

          # Remove built-in workspaces (Bazel recreates them)
          ${removeReposCmds}

          # Clear markers
          find "$bazelOut/external" -name '@*.marker' -exec "${builderPath}" -c 'echo > "$1"' _ {} \;

          # Remove VCS dirs
          find "$bazelOut/external" -type d \( -name .git -o -name .svn -o -name .hg \) \
            -exec rm -rf {} + 2>/dev/null || true

          # Remove top-level symlinks (may point to temp paths)
          find "$bazelOut/external" -maxdepth 1 -type l -delete

          # Patch symlinks to remove build dir references
          # Replace the source directory path first (more specific), then TMPDIR
          esc_srcdir=$(printf '%s\n' "$SRCDIR" | sed 's/[][\/.^$*|&]/\\&/g')
          esc_tmpdir=$(printf '%s\n' "$TMPDIR" | sed 's/[][\/.^$*|&]/\\&/g')
          find "$bazelOut/external" -type l | while IFS= read -r symlink; do
            new_target="$(readlink "$symlink" | sed -e "s|$esc_srcdir|__BAZEL_SRCDIR__|g" -e "s|$esc_tmpdir|__BAZEL_TMPDIR__|g")"
            rm "$symlink"
            ln -sf "$new_target" "$symlink"
          done

          # Strip build location from requirements.bzl
          find "$bazelOut/external" -name requirements.bzl | while IFS= read -r f; do
            sed -i '/# Generated from /d' "$f"
          done

          # Remove compiled Python
          find "$bazelOut" -name '*.pyc' -delete

          ${
            if scrubMap != {}
            then ''
              # --- Store path scrubbing ---
              # Binary substitutions must preserve offsets; text substitutions
              # stay compact. Rewrite through scratch files so read-only caches
              # retain their original modes. Only files containing a mapped
              # path need rewriting; large source archives otherwise trigger
              # several subprocesses for every unaffected source file.
              find "$bazelOut/external" -type f -print0 \
                | xargs -0 -r grep -aFlZ ${scrubMatchArgs} \
                | xargs -0 -r grep -IlZ . \
                | xargs -0 -r "${builderPath}" ${scrubTextFiles}
              find "$bazelOut/external" -type f -print0 \
                | xargs -0 -r grep -aFlZ ${scrubMatchArgs} \
                | xargs -0 -r grep -ILZ . \
                | xargs -0 -r "${builderPath}" ${scrubBinaryFiles}
            ''
            else ""
          }

          # --- Project-specific cleanup ---
          ${postFetch}

          # Copy external/ to output
          cp -a "$bazelOut/external" "$out"

          # Normalize permissions for reproducibility
          find "$out" -type f -exec chmod 644 {} +
          find "$out" -type d -exec chmod 755 {} +
        ''
      ];

      outputHash = hash;
      outputHashMode = "recursive";
      outputHashAlgo = "sha256";
      preferLocalBuild = true;
    }) {
      kind = "bazel-deps";
      hashMode = "recursive";
      sourceInputs = [builtins.toString src];
      builderParameters = {
        inherit bazelTarget bazelFlags bazelFetchFlags postPatch fetchPostPatch postFetch removeRepos populateBCR captureModuleLock system;
        environment = builtins.mapAttrs (_: value: builtins.toString value) env;
        scrub = scrubMap;
        tools = builtins.map builtins.toString tools;
        bazel = builtins.toString bazel;
        jdk = builtins.toString jdk;
      };
    };
in
  fetchBazelDeps
