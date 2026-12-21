##! aos-hub-worker-dist — the deployable Cloudflare Worker artifact, built
##! hermetically from source.
##!
##! Compiles `crates/hub/aos-hub-worker` to `wasm32-unknown-unknown` and emits
##! the `build/worker/` bundle (the `shim.mjs` ES-module entry plus the
##! `index.wasm` binary) that `wrangler deploy` uploads. The sibling
##! `aos-hub-worker-do-e2e` package boots this artifact under workerd with the
##! production `HubDb` Durable Object topology.
##!
##! ## Why this bypasses `worker-build`'s build engine
##!
##! `pkgs.worker-build` is the upstream wrapper, but it embeds `wasm-pack` as a
##! library and `wasm-pack` *downloads* its tools at build time — it fetches a
##! `wasm-bindgen` matching the crate version and (by default) a `binaryen`
##! `wasm-opt` from the network, with no offline mode plumbed through
##! `worker-build`. Both downloads are fatal in the hermetic Nix sandbox (no
##! network). So this package reproduces `worker-build`'s pipeline directly from
##! AOS-built tools — the same three steps, no network:
##!
##! 1. `cargo build -p aos-hub-worker --target wasm32-unknown-unknown
##!    --release` with the pinned workspace dependencies vendored offline.
##!    The `wasm32` std + `rust-lld` linker ship in `pkgs.rust` already.
##! 2. `wasm-bindgen --target bundler` (`pkgs.wasm-bindgen-cli`, version-locked
##!    to the crate's `wasm-bindgen` 0.2.125) generates `index_bg.js` +
##!    `index_bg.wasm` (and, for `worker` 0.8, a `snippets/` dir holding the
##!    crate's inline-JS panic-recovery state).
##! 3. The exact `worker-build` post-processing: rewrite the bindgen glue to
##!    import the WASM via a `glue.js` instantiation shim, drop in
##!    `worker-build`'s `shim.js` event-handler glue, and bundle the lot into a
##!    single `shim.mjs` ES module with source-built `pkgs.esbuild`.
##!    `index.wasm` remains separate; these are the two deploy modules.
##!
##! ## wasm-opt and size budget
##!
##! After `wasm-bindgen`, the emitted `index.wasm` is optimized with `wasm-opt
##! -O1 --strip-debug --strip-producers` from AOS's source-built `binaryen`
##! (`pkgs/tools/workerd/_binaryen.nix`), on top of fat LTO and `-Copt-level=z`
##! (`-O1` shrinks both raw and gzipped Cloudflare bundle size, whereas
##! binaryen's `-Os`/`-Oz` reordering degrades deflate compression by ~10%).
##! The default build compiles the lean `hybrid` Worker
##! (`//crates/hub/aos-hub-worker:wasm_hybrid_package`) without the `worker-only`
##! SQLite Durable Object monolith; `passthru.workerOnly` (`cargoFeatures =
##! "worker-only"`) retains the standalone `worker_only` build. Both production
##! variants enforce a hard `< 9 MiB` gzipped budget on `index.wasm` so builds
##! fail before crossing Cloudflare Workers' 10 MiB limit.
##!
##! ## Output layout
##!
##! ```text
##! $out/shim.mjs    the bundled ES-module Worker entry (the wrangler `main`)
##! $out/index.wasm  the wasm-bindgen module the shim imports
##! $out/assets/     first-party static files (CSS/JS/fonts under _assets/)
##!                  served directly by Cloudflare's CDN edge — see below
##! ```
##!
##! ## Static assets bypass the Worker
##!
##! The browse stylesheet, progressive-enhancement JS, and fonts are copied into
##! `$out/assets/_assets/` and declared to `wrangler` via an `[assets]` directory
##! binding. Cloudflare serves any request whose path matches a file there
##! *before* invoking the Worker, so `GET /_assets/*` is answered from the CDN
##! edge with no wasm instantiation — eliminating the per-request Worker spin-up
##! that an embedded-bytes handler would pay. The same bytes are embedded in the
##! native hub via `aos_hub_service::web::assets`, so the files in
##! `crates/hub/aos-hub-service/src/web/static_assets/` are the single source of truth;
##! only the delivery differs (the native hub has no CDN and serves them itself).
{
  lib,
  mkDerivation,
  aosWorkspaceSliceFor,
  buildPackages,
  # Extra feature selector for purpose-built artifacts.
  # Empty selects the lean hybrid production build; supports "worker-only",
  # "do-e2e", or "query-timing".
  cargoFeatures ? "",
  # Optional alternate filtered worker source snapshot (used by the revision-refusal fixture).
  workerSourceOverride ? null,
}: let
  version = "0.1.0";

  # Every generator and generated browser input is consumed on Linux even
  # when the final WebAssembly distribution is evaluated for Darwin.
  buildBinaryen = buildPackages.callPackage ./workerd/_binaryen.nix {};
  buildConsoleDist = buildPackages.aos-hub-console-dist;
  buildUploadDist = buildPackages.aos-hub-upload-dist;
  buildEsbuild = buildPackages.esbuild;
  buildWasmBindgen = buildPackages.wasm-bindgen-cli;
  buildNodejs = buildPackages.nodejs;
  esbuildBin = "${buildEsbuild}/bin/esbuild";
  staticAssetsDir = ../../crates/hub/aos-hub-service/src/web/static_assets;

  # Re-thread recipe-level overrides through a local builder function so
  # callers that swap `workerSourceOverride` or `cargoFeatures` rebuild the
  # Bazel wasm target and `hub_worker.env` source digest instead of only
  # overriding outer `mkDerivation` attributes.
  buildDist = args @ {
    cargoFeatures ? "",
    workerSourceOverride ? null,
  }: let
    workerSource =
      if workerSourceOverride != null
      then workerSourceOverride
      else (aosWorkspaceSliceFor {cargoFlags = "-p aos-hub-worker";}).src;

    wasmPackageLabel =
      if cargoFeatures == ""
      then "//crates/hub/aos-hub-worker:wasm_hybrid_package"
      else if cargoFeatures == "worker-only"
      then "//crates/hub/aos-hub-worker:wasm_package"
      else if cargoFeatures == "do-e2e"
      then "//crates/hub/aos-hub-worker:wasm_do_e2e_package"
      else if cargoFeatures == "query-timing"
      then "//crates/hub/aos-hub-worker:wasm_query_timing_package"
      else throw "aos-hub-worker-dist: unsupported cargoFeatures '${cargoFeatures}'";

    baseWorkerWorkspace = buildPackages.mkAosBazelWorkspace {
      root = ../..;
      sourceDirectories = ["api/proto" "crates" "tools/bazel"];
      toolchains = buildPackages.aosBazelWorkspace.toolchains;
      repositories =
        buildPackages.aosBazelRepositories
        // {
          aos_runtime_tools = buildPackages.mkAosBazelRuntimeTools {
            hubConsoleDist = buildConsoleDist;
            hubUploadDist = buildUploadDist;
            extraEnvFiles = {
              "hub_worker.env" = "AOS_HUB_WORKER_SOURCE_DIGEST=${builtins.hashString "sha256" (toString workerSource)}";
            };
          };
        };
    };

    workerWorkspace =
      if workerSourceOverride == null
      then baseWorkerWorkspace
      else
        baseWorkerWorkspace
        // {
          source = buildPackages.runCommand "aos-hub-worker-variant-workspace" {} ''
            cp -R ${baseWorkerWorkspace.source}/. "$out"
            chmod -R u+w "$out/crates/hub/aos-hub-worker/src"
            cp -R ${workerSourceOverride}/crates/hub/aos-hub-worker/src/. "$out/crates/hub/aos-hub-worker/src/"
          '';
        };

    wasmBuild = buildPackages.mkAosBazelBuild {
      pname = "aos-hub-worker-wasm-bazel-build";
      inherit version;
      workspace = workerWorkspace;
      targets = [wasmPackageLabel];
      bazelFlags = [
        "-c"
        "opt"
        "--platforms=//tools/bazel/toolchains:wasm32"
        "--@rules_rust//rust/settings:lto=fat"
        "--@rules_rust//rust/settings:codegen_units=1"
        "--@rules_rust//rust/settings:extra_rustc_flag=-Copt-level=z"
        "--@rules_rust//rust/settings:extra_rustc_flag=-Cpanic=abort"
        "--@rules_rust//rust/settings:extra_rustc_flag=-Cstrip=symbols"
      ];
    };

    wasmPackage = buildPackages.mkAosBazelPackage {
      pname = "aos-hub-worker-wasm";
      inherit version;
      build = wasmBuild;
      packageLabel = wasmPackageLabel;
      packageName = "aos-hub-worker";
      packageVersion = version;
      dontStrip = true;
      dontPatchELF = true;
    };

    drv = mkDerivation {
      platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
      pname = "aos-hub-worker-dist";
      smokeTest = lib.qualification.pythonScriptProbe {
        primary = {
          input = "The Worker shim, WebAssembly module, and static-asset tree.";
          operation = "Inspect the deployment surface and validate its binary module.";
          expected = "The shim references the module, the module is WebAssembly, and required static assets exist.";
          script = "import pathlib\nroot = pathlib.Path(\"@out@\")\nshim = (root / \"shim.mjs\").read_text()\nwasm = (root / \"index.wasm\").read_bytes()\nassets = root / \"assets/_assets\"\nassert \"index.wasm\" in shim and wasm.startswith(b\"\\\\0asm\")\nassert all((assets / name).stat().st_size > 0 for name in [\"style.css\", \"app.js\", \"theme.js\"])\nprint(\"aos-hub-worker-dist data passed\")\n";
          stdout = "aos-hub-worker-dist data passed\n";
        };
        badInput = {
          input = "A request for an undeclared Worker source map.";
          operation = "Resolve the absent source map in the deployment surface.";
          expected = "The immutable Worker bundle rejects the undeclared asset.";
          script = "import pathlib, sys\nif pathlib.Path(\"@out@/shim.mjs.map\").exists():\n    raise SystemExit(2)\nsys.stderr.write(\"aos-hub-worker-dist rejected invalid input\\n\")\nraise SystemExit(7)\n";
          stderr = "aos-hub-worker-dist rejected invalid input\n";
        };
      };

      inherit version;
      src = workerSource;
      sharedBuildCache = false;
      buildDeps = [buildWasmBindgen buildNodejs buildBinaryen];
      passthru = {
        src = workerSource;
        workerOnly = buildDist {
          cargoFeatures = "worker-only";
          inherit workerSourceOverride;
        };
        withWorkerSource = source:
          buildDist {
            inherit cargoFeatures;
            workerSourceOverride = source;
          };
      };

      phases = [
        {
          name = "bindgen";
          script = ''
            # Step 2 — wasm-bindgen with the bundler target, producing
            # build/index_bg.js + build/index_bg.wasm (the OUT_NAME=index names
            # worker-build's post-processing expects).
            mkdir -p build
            wasm-bindgen \
              --target bundler \
              --no-typescript \
              --out-dir build \
              --out-name index \
              ${wasmPackage}/aos_hub_worker.wasm
          '';
        }
        {
          name = "bundle";
          script = ''
            # Step 3 — replicate worker-build's worker-dir assembly + esbuild
            # bundle. Lay out build/worker/ exactly as worker-build does: the
            # bindgen wasm is renamed index.wasm; the glue keeps index_bg.js.
            mkdir -p build/worker
            mv build/index_bg.js   build/worker/index_bg.js
            mv build/index_bg.wasm build/worker/index.wasm
            # Optimize the bindgen-processed WebAssembly binary for gzipped
            # Cloudflare bundle size with AOS's source-built binaryen.
            "${buildBinaryen}/bin/wasm-opt" \
              -O1 \
              --strip-debug \
              --strip-producers \
              --enable-bulk-memory \
              --enable-mutable-globals \
              --enable-nontrapping-float-to-int \
              --enable-sign-ext \
              --enable-reference-types \
              --enable-multivalue \
              build/worker/index.wasm \
              -o build/worker/index.opt.wasm
            mv build/worker/index.opt.wasm build/worker/index.wasm
            # worker 0.8's glue imports an inline-JS snippet (the panic-recovery
            # `state`) via a relative `./snippets/...` path, so the directory must
            # travel alongside index_bg.js for esbuild to resolve the import.
            if [ -d build/snippets ]; then
              cp -r build/snippets build/worker/snippets
            fi

            # The generated glue must receive the instance exports before bindgen
            # initializes its externref table; initialization therefore runs from
            # shim.js after the index_bg.js/glue.js module cycle has completed.
            cat > build/worker/glue.js << 'GLUE'
            import wasmModule from './index.wasm';
            import * as imports from './index_bg.js';

            const instance = new WebAssembly.Instance(wasmModule, { "./index_bg.js": imports });

            export function initializeWasm() {
                instance.exports.__wbindgen_start();
            }

            export default instance.exports;
            GLUE

            # Initialize bindgen before wiring the worker-build event handlers.
            cat > build/worker/shim.js << 'SHIM'
            import * as imports from "./index_bg.js";
            export * from "./index_bg.js";
            import wasmModule from "./index.wasm";
            import { WorkerEntrypoint } from "cloudflare:workers";
            import { initializeWasm } from "./glue.js";

            initializeWasm();

            // Run an optional Worker start event after bindgen initialization.
            imports.start?.();

            export { wasmModule };

            class Entrypoint extends WorkerEntrypoint {
                async fetch(request) {
                    return await imports.fetch(request, this.env, this.ctx)
                }

                async queue(batch) {
                    return await imports.queue(batch, this.env, this.ctx)
                }

                async scheduled(event) {
                    return await imports.scheduled(event, this.env, this.ctx)
                }
            }

            const EXCLUDE_EXPORT = [
                "IntoUnderlyingByteSource",
                "IntoUnderlyingSink",
                "IntoUnderlyingSource",
                "MinifyConfig",
                "PolishConfig",
                "R2Range",
                "RequestRedirect",
                "fetch",
                "queue",
                "scheduled",
                "getMemory"
            ];

            Object.keys(imports).map(k => {
                if (!(EXCLUDE_EXPORT.includes(k) | k.startsWith("__"))) {
                    Entrypoint.prototype[k] = imports[k];
                }
            })

            export default Entrypoint;
            SHIM

            # Rewrite the bindgen glue's wasm provision so the wasm is supplied by
            # glue.js (worker-build's use_glue_import). Crucially, `wasm` stays a
            # mutable `let` initialized from glue.js — `worker` 0.8's glue also
            # ships a `__wbg_reset_state` panic-recovery path that *reassigns*
            # `wasm` (`wasm = wasmInstance.exports`), so importing it as a `const`
            # binding makes esbuild reject the bundle ("Cannot assign to import").
            # `__wbg_set_wasm` is retained for the same reason.
            REWRITE_JS="$TMPDIR/glue-rewrite.mjs"
            {
            printf '%s\n' "import { readFileSync, writeFileSync } from 'node:fs';"
            printf '%s\n' "const p = process.argv[2];"
            printf '%s\n' "let s = readFileSync(p, 'utf8');"
            # Match the bindgen `let wasm;` + `__wbg_set_wasm` setter regardless of
            # the exact whitespace/blank-line shape the bindgen version emits, and
            # replace it with a glue.js import that keeps `wasm` reassignable.
            printf '%s\n' "const re = /let wasm;\\s*export function __wbg_set_wasm\\(val\\)\\s*\\{\\s*wasm = val;\\s*\\}/;"
            printf '%s\n' "if (!re.test(s)) {"
            printf '%s\n' "  console.error('worker-dist: bindgen glue preamble mismatch; head was:');"
            printf '%s\n' "  console.error(s.slice(0, 400));"
            printf '%s\n' "  process.exit(1);"
            printf '%s\n' "}"
            printf '%s\n' "const B = \"\\nimport __wbg_glue from './glue.js';\\nlet wasm = __wbg_glue;\\nexport function __wbg_set_wasm(val) { wasm = val; }\\n\\nexport function getMemory() {\\n    return wasm.memory;\\n}\\n\";"
            printf '%s\n' "writeFileSync(p, s.replace(re, B));"
            } > "$REWRITE_JS"
            node "$REWRITE_JS" build/worker/index_bg.js

            # Bundle shim.js + its imports into one shim.mjs. index.wasm is kept
            # external so the deploy surface is { shim.mjs, index.wasm }. The
            # cloudflare: builtins are provided by the runtime, never bundled.
            ( cd build/worker
              "${esbuildBin}" \
                --external:./index.wasm \
                --external:cloudflare:sockets \
                --external:cloudflare:workers \
                --format=esm \
                --bundle \
                ./shim.js \
                --outfile=shim.mjs )

            # Install the deploy surface: the bundled shim plus the wasm module.
            mkdir -p "$out"
            cp build/worker/shim.mjs   "$out/shim.mjs"
            cp build/worker/index.wasm "$out/index.wasm"

            ${lib.optionalString (cargoFeatures == "" || cargoFeatures == "worker-only") ''
              # The disk-backed provider and bootstrap endpoint are permitted only
              # in the purpose-built workerd artifact. Fail the production closure
              # if an e2e route string survives feature gating.
              if grep -a -E -q '/_e2e/|aos_e2e_surface_|workerd-e2e' \
                "$out/shim.mjs" "$out/index.wasm"; then
                echo "worker-dist: do-e2e code leaked into the production artifact" >&2
                exit 1
              fi

              # Enforce Cloudflare Workers' compressed bundle budget with headroom.
              wasm_raw_bytes=$(wc -c < "$out/index.wasm")
              wasm_gz_bytes=$(gzip -9 -c "$out/index.wasm" | wc -c)
              echo "worker-dist: index.wasm raw=''${wasm_raw_bytes}B gz=''${wasm_gz_bytes}B (limit 9437184B)"
              if [ "$wasm_gz_bytes" -ge 9437184 ]; then
                echo "worker-dist: index.wasm gzipped size ''${wasm_gz_bytes}B exceeds 9 MiB budget" >&2
                exit 1
              fi
            ''}

            # Static assets served by Cloudflare's CDN edge (no Worker invocation).
            # Lay them out under `_assets/` so the on-edge path matches the URL the
            # browse pages + stylesheet reference (e.g. /_assets/style.css), and
            # rename the fonts to the lowercase-hyphenated URL names. The `_headers`
            # file gives stable browse assets a bounded lifetime and the generated,
            # content-addressed console bundle an immutable lifetime.
            mkdir -p "$out/assets/_assets"
            cp ${staticAssetsDir}/style.css "$out/assets/_assets/style.css"
            cp ${staticAssetsDir}/app.js    "$out/assets/_assets/app.js"
            cp ${staticAssetsDir}/theme.js  "$out/assets/_assets/theme.js"
            for page_asset in hub.css hub.js passkey.js upload.css upload.js upload-cache.js upload-registry.js; do
              cp ${staticAssetsDir}/"$page_asset" "$out/assets/_assets/$page_asset"
            done
            cp ${staticAssetsDir}/Geist-Variable.woff2 \
              "$out/assets/_assets/geist-sans-variable.woff2"
            cp ${staticAssetsDir}/GeistMono-Variable.woff2 \
              "$out/assets/_assets/geist-mono-variable.woff2"
            cp ${staticAssetsDir}/OFL.txt   "$out/assets/_assets/OFL.txt"
            # The order must match aos-hub-service/build.rs: pages name these files
            # by the version that the build script derives from the same bytes.
            cat ${staticAssetsDir}/style.css \
              ${staticAssetsDir}/app.js \
              ${staticAssetsDir}/theme.js \
              ${staticAssetsDir}/hub.css \
              ${staticAssetsDir}/hub.js \
              ${buildConsoleDist}/hub-console.js \
              ${buildConsoleDist}/hub-console_bg.wasm \
              ${buildConsoleDist}/hub-console.css \
              > "$TMPDIR/hub-console-version-input"
            # The generated bootstrap is immutable under the same content key.
            # Include its API contract revision so template-only changes cannot
            # leave browsers pinned to an older initializer.
            printf 'bootstrap-api=object-v1\n' \
              >> "$TMPDIR/hub-console-version-input"
            cat ${staticAssetsDir}/upload.js \
              ${staticAssetsDir}/upload-cache.js \
              ${staticAssetsDir}/upload-registry.js \
              ${staticAssetsDir}/upload.css \
              ${buildUploadDist}/hub-upload.js \
              ${buildUploadDist}/hub-upload_bg.wasm \
              >> "$TMPDIR/hub-console-version-input"
            sha256sum "$TMPDIR/hub-console-version-input" \
              > "$TMPDIR/hub-console-version-hash"
            cut -c1-8 "$TMPDIR/hub-console-version-hash" \
              > "$TMPDIR/hub-console-version"
            read -r console_version < "$TMPDIR/hub-console-version"
            cp ${buildConsoleDist}/hub-console.js \
              "$out/assets/_assets/hub-console-$console_version.js"
            cp ${buildConsoleDist}/hub-console_bg.wasm \
              "$out/assets/_assets/hub-console-''${console_version}_bg.wasm"
            cp ${buildConsoleDist}/hub-console.css \
              "$out/assets/_assets/hub-console-$console_version.css"
            printf "import init, { mount } from './hub-console-%s.js';\n\nawait init({ module_or_path: new URL('./hub-console-%s_bg.wasm', import.meta.url) });\nmount();\n" \
              "$console_version" "$console_version" \
              > "$out/assets/_assets/hub-console-bootstrap-$console_version.js"
            cp ${buildUploadDist}/hub-upload.js \
              "$out/assets/_assets/hub-upload-$console_version.js"
            cp ${buildUploadDist}/hub-upload_bg.wasm \
              "$out/assets/_assets/hub-upload-''${console_version}_bg.wasm"
            printf '/_assets/*\n  Cache-Control: public, max-age=3600, must-revalidate\n\n/_assets/hub-console*\n  Cache-Control: public, max-age=31536000, immutable\n\n/_assets/hub-upload*\n  Cache-Control: public, max-age=31536000, immutable\n' \
              > "$out/assets/_headers"
          '';
        }
      ];

      meta = {
        description = "Deployable AOS registry-hub Cloudflare Worker artifact (wasm + ES-module shim), built from source";
        homepage = "https://github.com/andyl/andyl-os";
        license = "MIT";
      };
    };
  in
    drv
    // {
      override = f:
        buildDist (
          args
          // (
            if builtins.isFunction f
            then f args
            else f
          )
        );
    };
in
  buildDist {
    inherit cargoFeatures workerSourceOverride;
  }
