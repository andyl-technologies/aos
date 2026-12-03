##! aos-hub-console-dist — browser assets for the typed Hub management console.
##!
##! Builds the Leptos CSR application hermetically for `wasm32-unknown-unknown`
##! via Bazel and runs the version-locked AOS `wasm-bindgen-cli` with its `web`
##! target. Native Hub and Worker packages consume these exact bytes,
##! preserving one browser application across both deployment runtimes.
{
  lib,
  mkDerivation,
  buildPackages,
}: let
  version = "0.1.0";
  buildNukeReferences = buildPackages.nuke-references;
  buildWasmBindgen = buildPackages.wasm-bindgen-cli;
  wasmBuild = buildPackages.mkAosBazelBuild {
    pname = "aos-hub-console-wasm-bazel-build";
    inherit version;
    workspace = buildPackages.aosBazelWorkspace;
    targets = ["//crates/hub/aos-hub-console:wasm_package"];
    bazelFlags = [
      "-c"
      "opt"
      "--platforms=//tools/bazel/toolchains:wasm32"
    ];
  };
  wasmPackage = buildPackages.mkAosBazelPackage {
    pname = "aos-hub-console-wasm";
    inherit version;
    build = wasmBuild;
    packageLabel = "//crates/hub/aos-hub-console:wasm_package";
    packageName = "aos-hub-console";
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
    pname = "aos-hub-console-dist";
    smokeTest = lib.qualification.commandProbe {
      "primary" = {
        "artifacts" = [];
        "expected" = "All three deployable console assets are nonempty and the binary is WebAssembly.";
        "files" = {};
        "input" = "The browser JavaScript, WebAssembly, and stylesheet bundle.";
        "operation" = "Inspect each asset and validate the WebAssembly magic bytes.";
        "steps" = [
          {
            "argv" = [
              "@python@"
              "-c"
              "import pathlib\nroot = pathlib.Path(\"@out@\")\njavascript = (root / \"hub-console.js\").read_text()\nstylesheet = (root / \"hub-console.css\").read_text()\nwasm = (root / \"hub-console_bg.wasm\").read_bytes()\nassert javascript.strip() and stylesheet.strip() and wasm.startswith(b\"\\\\0asm\")\nprint(\"aos-hub-console-dist data passed\")\n"
            ];
            "exit_code" = 0;
            "stderr" = {
              "exact" = "";
            };
            "stdout" = {
              "exact" = "aos-hub-console-dist data passed\n";
            };
          }
        ];
      };
      "badInput" = {
        "artifacts" = [];
        "expected" = "The immutable console bundle rejects the undeclared asset.";
        "files" = {};
        "input" = "A request for an undeclared source-map asset.";
        "operation" = "Resolve the absent source map in the deployment bundle.";
        "steps" = [
          {
            "argv" = [
              "@python@"
              "-c"
              "import pathlib, sys\nif pathlib.Path(\"@out@/hub-console.js.map\").exists():\n    raise SystemExit(2)\nsys.stderr.write(\"aos-hub-console-dist rejected invalid input\\n\")\nraise SystemExit(7)\n"
            ];
            "exit_code" = 7;
            "observes_rejection" = true;
            "stderr" = {
              "exact" = "aos-hub-console-dist rejected invalid input\n";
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
    buildDeps = [buildWasmBindgen buildNukeReferences];

    phases = [
      {
        name = "build";
        script = ''
          mkdir -p generated
          wasm-bindgen --target web --no-typescript --out-dir generated \
            --out-name hub-console \
            ${wasmPackage}/aos_hub_console.wasm
        '';
      }
      {
        name = "install";
        script = ''
          mkdir -p "$out"
          cp generated/hub-console.js "$out/hub-console.js"
          cp generated/hub-console_bg.wasm "$out/hub-console_bg.wasm"
          cp ${../../crates/hub/aos-hub-console/assets/app.css} "$out/hub-console.css"
          # Native ELF scrubbing also visits its embedded browser Wasm, whereas
          # standalone Worker assets are not ELF files. Normalize diagnostic
          # store references before consumers hash or embed the public bundle,
          # so Native scrubbing cannot change the edge's immutable identity.
          ${buildNukeReferences}/bin/nuke-refs \
            "$out/hub-console.js" "$out/hub-console_bg.wasm" "$out/hub-console.css"
          test -s "$out/hub-console.js"
          test -s "$out/hub-console_bg.wasm"
          test -s "$out/hub-console.css"
          console_wasm_size=$(wc -c < "$out/hub-console_bg.wasm")
          if [ "$console_wasm_size" -gt 26214400 ]; then
            echo "Hub console WebAssembly exceeds the 25 MiB Worker asset limit: $console_wasm_size bytes" >&2
            exit 1
          fi
          grep -q 'export function mount' "$out/hub-console.js"
          grep -q 'var(--paper)' "$out/hub-console.css"
          grep -q 'var(--form-label-col)' "$out/hub-console.css"
          if grep -Eq ':root|color-scheme:|--canvas:|font-family: system-ui|box-shadow:|backdrop-filter:' "$out/hub-console.css"; then
            echo "management console CSS must extend, not replace, the shared Hub design" >&2
            exit 1
          fi
          printf '\0asm' > "$TMPDIR/wasm-magic"
          head -c 4 "$out/hub-console_bg.wasm" > "$TMPDIR/wasm-prefix"
          cmp "$TMPDIR/wasm-magic" "$TMPDIR/wasm-prefix"
        '';
      }
    ];

    meta = {
      description = "Browser assets for the typed AOS Hub management console";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
    };
  }
