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
  buildBinaryen = buildPackages.callPackage ./workerd/_binaryen.nix {};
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
      "--@rules_rust//rust/settings:lto=fat"
      "--@rules_rust//rust/settings:codegen_units=1"
      "--@rules_rust//rust/settings:extra_exec_rustc_flag=--cfg=erase_components"
      "--@rules_rust//rust/settings:extra_rustc_flag=--cfg=erase_components"
      "--@rules_rust//rust/settings:extra_rustc_flag=-Copt-level=z"
      "--@rules_rust//rust/settings:extra_rustc_flag=-Cpanic=abort"
      "--@rules_rust//rust/settings:extra_rustc_flag=-Cstrip=symbols"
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
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "aos-hub-console-dist";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The browser JavaScript, WebAssembly, and stylesheet bundle.";
        operation = "Inspect each asset and validate the WebAssembly magic bytes.";
        expected = "All three deployable console assets are nonempty and the binary is WebAssembly.";
        script = "import pathlib\nroot = pathlib.Path(\"@out@\")\njavascript = (root / \"hub-console.js\").read_text()\nstylesheet = (root / \"hub-console.css\").read_text()\nwasm = (root / \"hub-console_bg.wasm\").read_bytes()\nassert javascript.strip() and stylesheet.strip() and wasm.startswith(b\"\\\\0asm\")\nprint(\"aos-hub-console-dist data passed\")\n";
        stdout = "aos-hub-console-dist data passed\n";
      };
      badInput = {
        input = "A request for an undeclared source-map asset.";
        operation = "Resolve the absent source map in the deployment bundle.";
        expected = "The immutable console bundle rejects the undeclared asset.";
        script = "import pathlib, sys\nif pathlib.Path(\"@out@/hub-console.js.map\").exists():\n    raise SystemExit(2)\nsys.stderr.write(\"aos-hub-console-dist rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "aos-hub-console-dist rejected invalid input\n";
      };
    };

    inherit version;
    src = null;
    sharedBuildCache = false;
    buildDeps = [buildBinaryen buildWasmBindgen buildNukeReferences];

    passthru.evidenceSources =
      wasmPackage.passthru.evidenceSources
      ++ [
        ./aos-hub-console-dist.nix
        ../../crates/hub/aos-hub-console/assets/app.css
      ];

    phases = [
      {
        name = "build";
        script = ''
          mkdir -p generated
          wasm-bindgen --target web --no-typescript --out-dir generated \
            --out-name hub-console \
            ${wasmPackage}/aos_hub_console.wasm
          # Use -O1 rather than -Os/-Oz: LLVM already optimized for -Copt-level=z
          # with fat LTO, and -O1 shrinks both raw and gzipped transfer size
          # whereas binaryen's -Os/-Oz local/function reordering hurts deflate.
          wasm-opt -O1 --strip-debug --strip-producers \
            --enable-bulk-memory --enable-mutable-globals \
            --enable-nontrapping-float-to-int --enable-sign-ext \
            --enable-reference-types --enable-multivalue \
            -o generated/hub-console_bg.opt.wasm \
            generated/hub-console_bg.wasm
          mv generated/hub-console_bg.opt.wasm generated/hub-console_bg.wasm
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
          gzip -9 -n -c "$out/hub-console_bg.wasm" > "$out/hub-console_bg.wasm.gz"
          test -s "$out/hub-console.js"
          test -s "$out/hub-console_bg.wasm"
          test -s "$out/hub-console_bg.wasm.gz"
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
