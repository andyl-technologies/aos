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
  cacheCommonScript =
    ''
      PYTHON3=${pkgs.lib.escapeShellArg "${pkgs.python3}/bin/python3"}
      WORKSPACE_SOURCE=${pkgs.lib.escapeShellArg "${workspace.source}"}
      WORKSPACE_LOCK=${pkgs.lib.escapeShellArg "${workspace.preparedLock}/MODULE.bazel.lock"}
      WORKSPACE_CONFIG=${pkgs.lib.escapeShellArg "${workspace.configuration}"}
      MUTATE_FIXTURE_PY=${pkgs.lib.escapeShellArg "${../../tools/bazel/tests/mutate_fixture.py}"}
      LAUNCHER_PY=${pkgs.lib.escapeShellArg "${../../tools/bazel/launcher.py}"}
      EXPORT_PACKAGES_PY=${pkgs.lib.escapeShellArg "${../../tools/bazel/metadata/export_packages.py}"}
      VERIFY_SCRIPTS=${pkgs.lib.escapeShellArg "${verifyScripts}"}
    ''
    + builtins.readFile ./_bazel-cache-common.sh;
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
    } (
      ''
        AOS_REAPI_LOCAL=${pkgs.lib.escapeShellArg "${pkgs.aos-reapi-local}/bin/aos-reapi-local"}
      ''
      + cacheCommonScript
      + "\n"
      + builtins.readFile ./_bazel-local-reapi.sh
    );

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
    } (
      cacheCommonScript
      + "\n"
      + builtins.readFile ./_bazel-disk-cache.sh
    );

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
