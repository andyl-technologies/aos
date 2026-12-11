##! Local REAPI, Rust disk-cache reuse, standalone disk-cache, and policy checks.
{
  pkgs,
  workspaces,
  rust-tests,
  boot-identity-package,
}: let
  inherit
    (workspaces)
    workspace
    rustWorkspace
    reapiWorkspace
    ;
  verifyScripts = builtins.path {
    path = ../../tools/bazel/tests;
    name = "aos-bazel-verify-scripts";
    filter = path: _type:
      pkgs.lib.elem (baseNameOf path) [
        "_events.py"
        "verify_cache.py"
        "verify_exec_log.py"
        "verify_local_reapi.py"
      ];
  };
in rec {
  reapi-workspace = reapiWorkspace;

  reapi-unit-tests = pkgs.mkAosBazelCheck {
    pname = "aos-bazel-reapi-unit-tests";
    workspace = reapi-workspace;
    targets = [
      "//crates/packages/aos-reapi-local:aos_reapi_local_test"
      "//crates/packages/aos-reapi-local:aos_reapi_local_doc_test"
    ];
  };

  reapi-lint-and-doc = pkgs.mkAosBazelBuild {
    pname = "aos-bazel-reapi-lint-and-doc";
    workspace = reapi-workspace;
    targets = [
      "//crates/packages/aos-reapi-local:aos_reapi_local_clippy"
      "//crates/packages/aos-reapi-local:aos_reapi_local_doc"
    ];
  };

  local-reapi =
    pkgs.runCommand "aos-bazel-local-reapi-check" {
      buildDeps = [
        pkgs.bazel
        pkgs.openjdk
        pkgs.python3
        pkgs.aos-reapi-local
        reapi-unit-tests
        reapi-lint-and-doc
      ];
    } ''
      mkdir -p "$TMPDIR/reapi-cache" "$TMPDIR/producer-ws" "$TMPDIR/consumer-ws" "$TMPDIR/exec-ws"
      cp -a ${workspace.source}/. "$TMPDIR/producer-ws/"
      cp -a ${workspace.source}/. "$TMPDIR/consumer-ws/"
      cp -a ${workspace.source}/. "$TMPDIR/exec-ws/"
      chmod -R u+w "$TMPDIR/producer-ws" "$TMPDIR/consumer-ws" "$TMPDIR/exec-ws"
      cp ${workspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/producer-ws/MODULE.bazel.lock"
      cp ${workspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/consumer-ws/MODULE.bazel.lock"
      cp ${workspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/exec-ws/MODULE.bazel.lock"

      ${pkgs.python3}/bin/python3 ${../../tools/bazel/tests/mutate_fixture.py} "$TMPDIR/consumer-ws"

      sock="$TMPDIR/reapi.sock"
      ${pkgs.aos-reapi-local}/bin/aos-reapi-local \
        --socket "$sock" \
        --cache-dir "$TMPDIR/reapi-cache" \
        --enable-execution \
        --jobs 4 \
        >"$TMPDIR/reapi.log" 2>&1 &
      reapi_pid=$!
      trap 'kill "$reapi_pid" 2>/dev/null || true; wait "$reapi_pid" 2>/dev/null || true' EXIT

      for _ in $(seq 1 100); do
        test -S "$sock" && break
        kill -0 "$reapi_pid" 2>/dev/null || { cat "$TMPDIR/reapi.log" >&2; exit 1; }
        sleep 0.05
      done
      test -S "$sock"

      run_build() {
        name="$1"
        ws="$2"
        extra_args="$3"
        out_dir="$TMPDIR/results/$name"
        mkdir -p "$out_dir/evidence"
        ${pkgs.python3}/bin/python3 ${../../tools/bazel/launcher.py} \
          --config ${workspace.configuration} --workspace "$ws" \
          --output-base "$TMPDIR/out-$name" --nix-sandbox \
          $extra_args \
          -- build //tools/bazel/tests/fixture:package \
          --execution_log_json_file="$out_dir/evidence/execution.json" \
          --build_event_json_file="$out_dir/evidence/events.json"
        ${pkgs.python3}/bin/python3 ${../../tools/bazel/metadata/export_packages.py} \
          --events "$out_dir/evidence/events.json" --output "$out_dir/packages"
      }

      # 1. Verify remote cache (--remote_cache=unix://...) hit reuse and exact outputs.
      run_build producer "$TMPDIR/producer-ws" "--remote-socket $sock"
      run_build consumer "$TMPDIR/consumer-ws" "--remote-socket $sock"
      run_build uncached "$TMPDIR/consumer-ws" ""

      ${pkgs.python3}/bin/python3 ${verifyScripts}/verify_cache.py \
        --producer "$TMPDIR/results/producer" \
        --consumer "$TMPDIR/results/consumer" \
        --uncached "$TMPDIR/results/uncached" \
        --output "$TMPDIR/cache-verify"

      # 2. Verify remote execution (--remote_executor=unix://...) on a fresh CAS.
      kill "$reapi_pid" 2>/dev/null || true
      wait "$reapi_pid" 2>/dev/null || true
      rm -rf "$TMPDIR/reapi-cache-exec" "$sock"
      mkdir -p "$TMPDIR/reapi-cache-exec"

      ${pkgs.aos-reapi-local}/bin/aos-reapi-local \
        --socket "$sock" \
        --cache-dir "$TMPDIR/reapi-cache-exec" \
        --enable-execution \
        --jobs 4 \
        >"$TMPDIR/reapi-exec.log" 2>&1 &
      reapi_pid=$!

      for _ in $(seq 1 100); do
        test -S "$sock" && break
        kill -0 "$reapi_pid" 2>/dev/null || { cat "$TMPDIR/reapi-exec.log" >&2; exit 1; }
        sleep 0.05
      done
      test -S "$sock"

      run_build remote-exec-1 "$TMPDIR/exec-ws" "--remote-socket $sock --remote-exec"
      run_build remote-exec-2 "$TMPDIR/exec-ws" "--remote-socket $sock --remote-exec"

      ${pkgs.python3}/bin/python3 ${verifyScripts}/verify_local_reapi.py \
        "$TMPDIR/results/remote-exec-1" \
        "$TMPDIR/results/remote-exec-2"

      mkdir -p "$out"
      printf 'PASS\n' > "$out/result"
    '';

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

      ${pkgs.python3}/bin/python3 ${verifyScripts}/verify_exec_log.py \
        "$TMPDIR/exec-b.json"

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

      ${pkgs.python3}/bin/python3 ${../../tools/bazel/tests/mutate_fixture.py} "$TMPDIR/consumer-ws"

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

      ${pkgs.python3}/bin/python3 ${verifyScripts}/verify_cache.py \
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
}
