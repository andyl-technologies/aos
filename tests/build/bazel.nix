##! Qualification entry points for the first-party Bazel workspace foundation.
{
  pkgs,
  sharedBazelCacheDir ? null,
}: let
  workspace = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = ["tools/bazel/toolchains" "tools/bazel/rules" "tools/bazel/tests/fixture"];
  };
  rustWorkspace = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = [
      "tools/bazel/toolchains"
      "tools/bazel/rules"
      "crates/core/aos-core"
      "crates/boot/aos-boot-identity"
      "crates/linux/aos-linux-project-quota"
      "crates/artifacts/aos-nar"
    ];
    analysisTargets = [
      "//crates/core/aos-core:aos_core"
      "//crates/boot/aos-boot-identity:package"
      "//crates/linux/aos-linux-project-quota:aos_linux_project_quota"
      "//crates/artifacts/aos-nar:aos_nar"
    ];
  };
in
  rec {
    toolchains = pkgs.aosBazelToolchains;
    crates = pkgs.aosBazelCrates;
    fixtures = pkgs.mkAosBazelBuild {
      pname = "aos-bazel-fixtures";
      inherit workspace;
      targets = ["//tools/bazel/tests/fixture:package"];
    };
    package = pkgs.mkAosBazelPackage {
      pname = "aos-bazel-fixture";
      version = "1.0.0";
      build = fixtures;
      packageLabel = "//tools/bazel/tests/fixture:package";
      runtimeDeps = [pkgs.gcc-libs];
    };
    runtime = pkgs.runCommand "aos-bazel-fixture-runtime" {} ''
      test "$(${package}/bin/rust-fixture)" = 'answer=42'
      test "$(${package}/bin/cpp-fixture)" = 'answer=42'
      mkdir -p "$out"
      cp ${package}/nix-support/bazel-package.json "$out/manifest.json"
    '';
    unit = pkgs.mkAosBazelCheck {
      pname = "aos-bazel-fixture-unit";
      inherit workspace;
      targets = ["//tools/bazel/tests/fixture:rust_test"];
    };
    rust-tests = pkgs.mkAosBazelCheck {
      pname = "aos-bazel-rust-workspace-tests";
      workspace = rustWorkspace;
      targets = [
        "//crates/core/aos-core:aos_core_test"
        "//crates/boot/aos-boot-identity:aos_boot_identity_test"
        "//crates/linux/aos-linux-project-quota:aos_linux_project_quota_test"
        "//crates/artifacts/aos-nar:aos_nar_test"
      ];
    };
    boot-identity-build = pkgs.mkAosBazelBuild {
      pname = "aos-bazel-boot-identity-build";
      workspace = rustWorkspace;
      targets = ["//crates/boot/aos-boot-identity:package"];
    };
    boot-identity-package = pkgs.mkAosBazelPackage {
      pname = "aos-boot-identity";
      version = "0.1.0";
      build = boot-identity-build;
      packageLabel = "//crates/boot/aos-boot-identity:package";
      runtimeDeps = [pkgs.gcc-libs];
    };
    # Verify real first-party Rust crates compile, pass unit tests, install via
    # mkAosBazelPackage, and reuse third-party @aos_crates actions from disk cache.
    workspace-rust =
      pkgs.runCommand "aos-bazel-rust-workspace-check" {
        buildDeps = [pkgs.bazel pkgs.openjdk pkgs.python3 rust-tests];
      } ''
        if ${boot-identity-package}/bin/aos-boot-identity unexpected extra 2>"$TMPDIR/boot-id.err"; then
          echo "aos-boot-identity unexpectedly accepted invalid arguments" >&2
          exit 1
        fi
        grep -Fq 'usage:' "$TMPDIR/boot-id.err"

        mkdir -p "$TMPDIR/disk-cache" "$TMPDIR/ws-a" "$TMPDIR/ws-b"
        cp -a ${rustWorkspace.source}/. "$TMPDIR/ws-a/"
        cp -a ${rustWorkspace.source}/. "$TMPDIR/ws-b/"
        chmod -R u+w "$TMPDIR/ws-a" "$TMPDIR/ws-b"
        cp ${rustWorkspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/ws-a/MODULE.bazel.lock"
        cp ${rustWorkspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/ws-b/MODULE.bazel.lock"

        # Touch a first-party Rust source file; third-party @aos_crates compile
        # actions must still hit the shared disk cache in a fresh output base.
        printf '\n// cache reuse probe\n' >> "$TMPDIR/ws-b/crates/core/aos-core/src/lib.rs"

        ${pkgs.python3}/bin/python3 ${../../tools/bazel/launcher.py} \
          --config ${rustWorkspace.configuration} --workspace "$TMPDIR/ws-a" \
          --output-base "$TMPDIR/out-a" --nix-sandbox --cache "$TMPDIR/disk-cache" \
          -- build //crates/core/aos-core:aos_core \
          --execution_log_json_file="$TMPDIR/exec-a.json"

        ${pkgs.python3}/bin/python3 ${../../tools/bazel/launcher.py} \
          --config ${rustWorkspace.configuration} --workspace "$TMPDIR/ws-b" \
          --output-base "$TMPDIR/out-b" --nix-sandbox --cache "$TMPDIR/disk-cache" \
          -- build //crates/core/aos-core:aos_core \
          --execution_log_json_file="$TMPDIR/exec-b.json"

        ${pkgs.python3}/bin/python3 - "$TMPDIR/exec-b.json" <<'PY'
        import json, sys
        from pathlib import Path

        text = Path(sys.argv[1]).read_text()
        decoder = json.JSONDecoder()
        events = []
        while text.strip():
            text = text.lstrip()
            event, length = decoder.raw_decode(text)
            events.append(event)
            text = text[length:]

        rustc = [e for e in events if e.get("mnemonic") == "Rustc"]
        aos_core = [e for e in rustc if e.get("targetLabel") == "//crates/core/aos-core:aos_core"]
        external = [e for e in rustc if "aos_crates" in e.get("targetLabel", "")]
        if len(aos_core) != 1 or aos_core[0].get("cacheHit"):
            raise SystemExit(f"expected edited aos-core to recompile, got {aos_core}")
        if not external:
            raise SystemExit("expected third-party @aos_crates Rustc actions in execution log")
        misses = [e["targetLabel"] for e in external if not e.get("cacheHit")]
        if misses:
            raise SystemExit(f"expected all @aos_crates Rustc actions to hit disk cache, misses: {misses}")
        PY

        mkdir -p "$out"
        printf 'PASS\n' > "$out/result"
      '';
    # Self-contained cross-output-base disk cache proof that runs inside a
    # single offline Nix check without requiring host sandbox cache mounts.
    disk-cache =
      pkgs.runCommand "aos-bazel-disk-cache-check" {
        buildDeps = [pkgs.bazel pkgs.openjdk pkgs.python3];
      } ''
        mkdir -p "$TMPDIR/disk-cache" "$TMPDIR/producer-ws" "$TMPDIR/consumer-ws"
        cp -a ${workspace.source}/. "$TMPDIR/producer-ws/"
        cp -a ${workspace.source}/. "$TMPDIR/consumer-ws/"
        chmod -R u+w "$TMPDIR/producer-ws" "$TMPDIR/consumer-ws"
        cp ${workspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/producer-ws/MODULE.bazel.lock"
        cp ${workspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/consumer-ws/MODULE.bazel.lock"

        ${pkgs.python3}/bin/python3 - "$TMPDIR/consumer-ws" <<'PY'
        from pathlib import Path
        import sys

        root = Path(sys.argv[1]) / "tools/bazel/tests/fixture"
        for filename, original, replacement in [
            ("main.rs", "fixture_library::answer()", "fixture_library::answer() + 1"),
            ("main.cc", "fixture_answer()", "fixture_answer() + 1"),
        ]:
            path = root / filename
            text = path.read_text()
            if text.count(original) != 1:
                raise ValueError(f"fixture edit no longer applies: {filename}")
            path.write_text(text.replace(original, replacement))
        PY

        run_build() {
          name="$1"
          ws="$2"
          cache_arg="$3"
          out_dir="$TMPDIR/results/$name"
          mkdir -p "$out_dir/evidence"
          ${pkgs.python3}/bin/python3 ${../../tools/bazel/launcher.py} \
            --config ${workspace.configuration} --workspace "$ws" \
            --output-base "$TMPDIR/out-$name" --nix-sandbox \
            $cache_arg \
            -- build //tools/bazel/tests/fixture:package \
            --execution_log_json_file="$out_dir/evidence/execution.json" \
            --build_event_json_file="$out_dir/evidence/events.json"
          ${pkgs.python3}/bin/python3 ${../../tools/bazel/metadata/export_packages.py} \
            --events "$out_dir/evidence/events.json" --output "$out_dir/packages"
        }

        run_build producer "$TMPDIR/producer-ws" "--cache $TMPDIR/disk-cache"
        run_build consumer "$TMPDIR/consumer-ws" "--cache $TMPDIR/disk-cache"
        run_build uncached "$TMPDIR/consumer-ws" ""

        ${pkgs.python3}/bin/python3 ${../../tools/bazel/tests/verify_cache.py} \
          --producer "$TMPDIR/results/producer" \
          --consumer "$TMPDIR/results/consumer" \
          --uncached "$TMPDIR/results/uncached" \
          --output "$out"
      '';
    policy =
      pkgs.runCommand "aos-bazel-policy-checks" {
        buildDeps = [pkgs.python3];
        src = builtins.path {
          path = ../../tools/bazel;
          name = "aos-bazel-policy-tests";
          filter = path: type:
            type
            == "directory"
            && baseNameOf path != "__pycache__"
            || pkgs.lib.hasSuffix ".py" (baseNameOf path);
        };
      } ''
        PYTHONDONTWRITEBYTECODE=1 ${pkgs.python3}/bin/python3 -m unittest discover \
          -s "$src/tests" -p 'test_*.py'
        mkdir -p "$out"
        printf 'PASS\n' > "$out/result"
      '';
    all = pkgs.runCommand "aos-bazel-checks" {buildDeps = [runtime unit disk-cache workspace-rust policy];} ''
      mkdir -p "$out"
      printf 'PASS\n' > "$out/result"
    '';
  }
  // pkgs.lib.optionalAttrs (sharedBazelCacheDir != null) {
    cache = import ./_bazel-cache.nix {inherit pkgs workspace;};
  }
