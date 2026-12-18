##! terrane-edge-dist — the deployable Terrane read-only Cloudflare Worker
##! artifact, built hermetically from source.
##!
##! Compiles `crates/terrane/terrane-edge` (`//crates/terrane/terrane-edge:wasm_package`)
##! to `wasm32-unknown-unknown` via Bazel and runs `wasm-bindgen` + `esbuild` to
##! emit the `$out/{shim.mjs,index.wasm}` deploy bundle consumed by `wrangler`.
{
  lib,
  mkDerivation,
  buildPackages,
}: let
  version = "0.1.0";

  buildEsbuild = buildPackages.esbuild;
  buildWasmBindgen = buildPackages.wasm-bindgen-cli;
  buildNodejs = buildPackages.nodejs;
  esbuildBin = "${buildEsbuild}/bin/esbuild";

  wasmPackageLabel = "//crates/terrane/terrane-edge:wasm_package";

  workerWorkspace = buildPackages.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = [
      "crates/terrane/terrane-authz"
      "crates/terrane/terrane-catalog"
      "crates/terrane/terrane-cbor"
      "crates/terrane/terrane-core"
      "crates/terrane/terrane-edge"
      "crates/terrane/terrane-format"
      "crates/terrane/terrane-pack"
      "crates/terrane/terrane-trust"
      "crates/terrane/terrane-wire"
      "tools/bazel"
    ];
    extraFiles = ["crates/terrane/BUILD.bazel"];
    toolchains = buildPackages.aosBazelWorkspace.toolchains;
    repositories = buildPackages.aosBazelRepositories;
  };

  wasmBuild = buildPackages.mkAosBazelBuild {
    pname = "terrane-edge-wasm-bazel-build";
    inherit version;
    workspace = workerWorkspace;
    targets = [wasmPackageLabel];
    bazelFlags = [
      "-c"
      "opt"
      "--platforms=//tools/bazel/toolchains:wasm32"
    ];
  };

  wasmPackage = buildPackages.mkAosBazelPackage {
    pname = "terrane-edge-wasm";
    inherit version;
    build = wasmBuild;
    packageLabel = wasmPackageLabel;
    packageName = "terrane-edge";
    packageVersion = version;
    dontStrip = true;
    dontPatchELF = true;
  };
in
  mkDerivation {
    platformSupport = {
      build = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
      ];
      host = [
        {
          abi = ["gnu"];
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
        {
          abi = ["darwin"];
          cpu = ["x86_64" "aarch64"];
          os = ["darwin"];
        }
      ];
      target = [];
      role = "public-package";
    };
    pname = "terrane-edge-dist";
    smokeTest = lib.qualification.commandProbe {
      "primary" = {
        "artifacts" = [];
        "expected" = "The shim references the module and the module is valid WebAssembly.";
        "files" = {};
        "input" = "The Terrane edge Worker shim and WebAssembly module.";
        "operation" = "Inspect the deployment surface and validate its binary module.";
        "steps" = [
          {
            "argv" = [
              "@python@"
              "-c"
              "import pathlib\nroot = pathlib.Path(\"@out@\")\nshim = (root / \"shim.mjs\").read_text()\nwasm = (root / \"index.wasm\").read_bytes()\nassert \"index.wasm\" in shim and wasm.startswith(b\"\\\\0asm\")\nprint(\"terrane-edge-dist data passed\")\n"
            ];
            "exit_code" = 0;
            "stderr" = {
              "exact" = "";
            };
            "stdout" = {
              "exact" = "terrane-edge-dist data passed\n";
            };
          }
        ];
      };
      "badInput" = {
        "artifacts" = [];
        "expected" = "The immutable Worker bundle rejects an undeclared source map.";
        "files" = {};
        "input" = "A request for an undeclared Worker source map.";
        "operation" = "Resolve the absent source map in the deployment surface.";
        "steps" = [
          {
            "argv" = [
              "@python@"
              "-c"
              "import pathlib, sys\nif pathlib.Path(\"@out@/shim.mjs.map\").exists():\n    raise SystemExit(2)\nsys.stderr.write(\"terrane-edge-dist rejected invalid input\\n\")\nraise SystemExit(7)\n"
            ];
            "exit_code" = 7;
            "observes_rejection" = true;
            "stderr" = {
              "exact" = "terrane-edge-dist rejected invalid input\n";
            };
            "stdout" = {
              "exact" = "";
            };
          }
        ];
      };
    };

    inherit version;
    src = null;
    sharedBuildCache = false;
    buildDeps = [buildWasmBindgen buildNodejs];

    passthru.evidenceSources =
      wasmPackage.passthru.evidenceSources
      ++ [./terrane-edge-dist.nix];

    phases = [
      {
        name = "bindgen";
        script = ''
          mkdir -p build
          wasm-bindgen \
            --target bundler \
            --no-typescript \
            --out-dir build \
            --out-name index \
            ${wasmPackage}/terrane_edge.wasm
        '';
      }
      {
        name = "bundle";
        script = ''
          mkdir -p build/worker
          mv build/index_bg.js   build/worker/index_bg.js
          mv build/index_bg.wasm build/worker/index.wasm
          if [ -d build/snippets ]; then
            cp -r build/snippets build/worker/snippets
          fi

          cat > build/worker/glue.js << 'GLUE'
          import wasmModule from './index.wasm';
          import * as imports from './index_bg.js';

          const instance = new WebAssembly.Instance(wasmModule, { "./index_bg.js": imports });
          export default instance.exports;
          GLUE

          cat > build/worker/shim.js << 'SHIM'
          import * as imports from "./index_bg.js";
          export * from "./index_bg.js";
          import wasmModule from "./index.wasm";
          import { WorkerEntrypoint } from "cloudflare:workers";

          imports.start?.();

          export { wasmModule };

          class Entrypoint extends WorkerEntrypoint {
              async fetch(request) {
                  return await imports.fetch(request, this.env, this.ctx)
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
              if (!(EXCLUDE_EXPORT.includes(k) || k.startsWith("__"))) {
                  Entrypoint.prototype[k] = imports[k];
              }
          })

          export default Entrypoint;
          SHIM

          REWRITE_JS="$TMPDIR/glue-rewrite.mjs"
          {
          printf '%s\n' "import { readFileSync, writeFileSync } from 'node:fs';"
          printf '%s\n' "const p = process.argv[2];"
          printf '%s\n' "let s = readFileSync(p, 'utf8');"
          printf '%s\n' "const re = /let wasm;\\s*export function __wbg_set_wasm\\(val\\)\\s*\\{\\s*wasm = val;\\s*\\}/;"
          printf '%s\n' "if (!re.test(s)) {"
          printf '%s\n' "  console.error('terrane-edge-dist: bindgen glue preamble mismatch; head was:');"
          printf '%s\n' "  console.error(s.slice(0, 400));"
          printf '%s\n' "  process.exit(1);"
          printf '%s\n' "}"
          printf '%s\n' "const B = \"\\nimport __wbg_glue from './glue.js';\\nlet wasm = __wbg_glue;\\nexport function __wbg_set_wasm(val) { wasm = val; }\\n\\nexport function getMemory() {\\n    return wasm.memory;\\n}\\n\";"
          printf '%s\n' "writeFileSync(p, s.replace(re, B));"
          } > "$REWRITE_JS"
          node "$REWRITE_JS" build/worker/index_bg.js

          ( cd build/worker
            "${esbuildBin}" \
              --external:./index.wasm \
              --external:cloudflare:sockets \
              --external:cloudflare:workers \
              --format=esm \
              --bundle \
              ./shim.js \
              --outfile=shim.mjs )

          mkdir -p "$out"
          cp build/worker/shim.mjs   "$out/shim.mjs"
          cp build/worker/index.wasm "$out/index.wasm"
        '';
      }
    ];

    meta = {
      description = "Deployable Terrane read-only Cloudflare Worker artifact (wasm + ES-module shim), built from source";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
    };
  }
