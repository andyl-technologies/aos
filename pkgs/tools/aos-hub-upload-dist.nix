##! aos-hub-upload-dist — browser upload engine for Hub caches and registries.
##!
##! Builds `crates/hub/aos-hub-upload` hermetically for `wasm32-unknown-unknown`
##! via Bazel and runs the version-locked AOS `wasm-bindgen-cli` with its `web`
##! target. Native Hub and Worker packages consume these exact bytes, so both
##! serve the engine under the same content-addressed name.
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
    pname = "aos-hub-upload-wasm-bazel-build";
    inherit version;
    workspace = buildPackages.aosBazelWorkspace;
    targets = ["//crates/hub/aos-hub-upload:wasm_package"];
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
    pname = "aos-hub-upload-wasm";
    inherit version;
    build = wasmBuild;
    packageLabel = "//crates/hub/aos-hub-upload:wasm_package";
    packageName = "aos-hub-upload";
    packageVersion = version;
    dontStrip = true;
    dontPatchELF = true;
  };
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "aos-hub-upload-dist";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The browser upload engine's JavaScript and WebAssembly files.";
        operation = "Inspect each file and validate the WebAssembly magic bytes.";
        expected = "Both deployable files are nonempty and the binary is WebAssembly.";
        script = "import pathlib\nroot = pathlib.Path(\"@out@\")\njavascript = (root / \"hub-upload.js\").read_text()\nwasm = (root / \"hub-upload_bg.wasm\").read_bytes()\nassert javascript.strip() and wasm.startswith(b\"\\0asm\")\nprint(\"aos-hub-upload-dist data passed\")\n";
        stdout = "aos-hub-upload-dist data passed\n";
      };
      badInput = {
        input = "A request for an undeclared source-map asset.";
        operation = "Resolve the absent source map in the deployment bundle.";
        expected = "The immutable upload bundle rejects the undeclared asset.";
        script = "import pathlib, sys\nif pathlib.Path(\"@out@/hub-upload.js.map\").exists():\n    raise SystemExit(2)\nsys.stderr.write(\"aos-hub-upload-dist rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "aos-hub-upload-dist rejected invalid input\n";
      };
    };

    inherit version;
    src = null;
    sharedBuildCache = false;
    buildDeps = [buildBinaryen buildWasmBindgen buildNukeReferences];
    passthru.evidenceSources =
      wasmPackage.passthru.evidenceSources
      ++ [./aos-hub-upload-dist.nix];

    phases = [
      {
        name = "build";
        script = ''
          mkdir -p generated
          wasm-bindgen --target web --no-typescript --out-dir generated \
            --out-name hub-upload \
            ${wasmPackage}/aos_hub_upload.wasm
          # Use -O1 rather than -Os/-Oz: LLVM already optimized for -Copt-level=z
          # with fat LTO, and -O1 shrinks both raw and gzipped transfer size
          # whereas binaryen's -Os/-Oz local/function reordering hurts deflate.
          wasm-opt -O1 --strip-debug --strip-producers \
            --enable-bulk-memory --enable-mutable-globals \
            --enable-nontrapping-float-to-int --enable-sign-ext \
            --enable-reference-types --enable-multivalue \
            -o generated/hub-upload_bg.opt.wasm \
            generated/hub-upload_bg.wasm
          mv generated/hub-upload_bg.opt.wasm generated/hub-upload_bg.wasm
        '';
      }
      {
        name = "install";
        script = ''
          mkdir -p "$out"
          cp generated/hub-upload.js "$out/hub-upload.js"
          cp generated/hub-upload_bg.wasm "$out/hub-upload_bg.wasm"
          # Native ELF scrubbing also visits its embedded browser Wasm, whereas
          # standalone Worker assets are not ELF files. Normalize diagnostic
          # store references before consumers hash or embed the public bundle,
          # so Native scrubbing cannot change the edge's immutable identity.
          ${buildNukeReferences}/bin/nuke-refs \
            "$out/hub-upload.js" "$out/hub-upload_bg.wasm"
          gzip -9 -n -c "$out/hub-upload_bg.wasm" > "$out/hub-upload_bg.wasm.gz"
          test -s "$out/hub-upload.js"
          test -s "$out/hub-upload_bg.wasm"
          test -s "$out/hub-upload_bg.wasm.gz"
          upload_wasm_size=$(wc -c < "$out/hub-upload_bg.wasm")
          if [ "$upload_wasm_size" -gt 26214400 ]; then
            echo "Hub upload engine WebAssembly exceeds the 25 MiB Worker asset limit: $upload_wasm_size bytes" >&2
            exit 1
          fi
          grep -q 'export class Engine' "$out/hub-upload.js"
          printf '\0asm' > "$TMPDIR/wasm-magic"
          head -c 4 "$out/hub-upload_bg.wasm" > "$TMPDIR/wasm-prefix"
          cmp "$TMPDIR/wasm-magic" "$TMPDIR/wasm-prefix"
        '';
      }
    ];

    meta = {
      description = "Browser upload engine for AOS Hub binary caches and registries";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
    };
  }
