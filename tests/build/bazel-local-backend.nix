##! Verifies third-party mkBazelPackage hermeticity, local disk-cache, and Unix-socket REAPI wiring.
{
  pkgs,
  lib,
  system,
  crossSystem,
}: let
  plainPkgs = (import ../.. {inherit system crossSystem;}).pkgs;
  diskCachePkgs =
    (import ../.. {
      inherit system crossSystem;
      sharedBazelCacheDir = "/aos-build-cache/bazel";
    })
    .pkgs;
  remoteCachePkgs =
    (import ../.. {
      inherit system crossSystem;
      sharedBazelRemoteSocket = "/tmp/aos-bazel-remote-cache.sock";
    })
    .pkgs;
  remoteExecPkgs =
    (import ../.. {
      inherit system crossSystem;
      sharedBazelRemoteSocket = "/tmp/aos-bazel-remote-exec.sock";
      sharedBazelRemoteExec = true;
    })
    .pkgs;

  emptyDeps = pkgs.runCommand "bazel-local-backend-empty-deps" {} ''
    mkdir -p "$out/repository_cache"
  '';

  dummySrc = pkgs.runCommand "bazel-local-backend-src" {} ''
    mkdir -p "$out"
    printf 'module(name = "probe")\n' > "$out/MODULE.bazel"
  '';

  fakeBazel = pkgs.writeShellScriptBin "bazel" ''
    cp .bazelrc "$TMPDIR/captured.bazelrc"
    printf '%s\n' "$@" > "$TMPDIR/captured.args"
    printf '%s\n' "$PATH" > "$TMPDIR/captured.path"
  '';

  mkProbe = {
    pkgSet,
    pname,
    preBazelBuild ? "",
  }:
    pkgSet.mkBazelPackage {
      inherit pname;
      version = "0";
      src = dummySrc;
      bazelDeps = emptyDeps;
      bazel = fakeBazel;
      bazelTarget = "//:probe";
      tools = [pkgs.coreutils pkgs.python3];
      dontNukeRefs = true;
      inherit preBazelBuild;
      installPhase = ''
        mkdir -p "$out"
        cp "$TMPDIR/captured.bazelrc" "$out/bazelrc"
        cp "$TMPDIR/captured.args" "$out/args"
        cp "$TMPDIR/captured.path" "$out/path"
        shell_exec=$(sed -n 's/^--shell_executable=//p' "$out/args")
        test -x "$shell_exec"
        cp "$shell_exec" "$out/bash-with-path"
      '';
    };

  mkUnixSocketScript = socketPath: ''
    ${pkgs.python3}/bin/python3 - ${lib.escapeShellArg socketPath} <<'PY' &
    import os, socket, sys, time
    path = sys.argv[1]
    if os.path.exists(path):
        os.unlink(path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(path)
    sock.listen(1)
    time.sleep(30)
    PY
    AOS_TEST_SOCK_PID=$!
    trap 'kill "$AOS_TEST_SOCK_PID" 2>/dev/null || true' EXIT
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
      [ -S ${lib.escapeShellArg socketPath} ] && break
      sleep 0.05
    done
    test -S ${lib.escapeShellArg socketPath}
  '';

  plainProbe = mkProbe {
    pkgSet = plainPkgs;
    pname = "third-party-probe-plain";
  };

  diskCacheProbe = mkProbe {
    pkgSet = diskCachePkgs;
    pname = "third-party-probe-disk-cache";
  };

  remoteCacheProbe = mkProbe {
    pkgSet = remoteCachePkgs;
    pname = "third-party-probe-remote-cache";
    preBazelBuild = mkUnixSocketScript "/tmp/aos-bazel-remote-cache.sock";
  };

  remoteExecProbe = mkProbe {
    pkgSet = remoteExecPkgs;
    pname = "third-party-probe-remote-exec";
    preBazelBuild = mkUnixSocketScript "/tmp/aos-bazel-remote-exec.sock";
  };
in
  pkgs.mkDerivation {
    pname = "bazel-local-backend-check";
    version = "0";
    src = null;
    buildDeps = [pkgs.grep pkgs.sed];
    phases = [
      {
        name = "check";
        script = ''
          assert_nix_only_path() {
            label=$1
            path_value=$2
            if [ -z "$path_value" ]; then
              echo "$label PATH must not be empty" >&2
              exit 1
            fi
            old_ifs=$IFS
            IFS=:
            for entry in $path_value; do
              case "$entry" in
                /nix/store/*) ;;
                *)
                  echo "$label PATH contains non-Nix entry: $entry" >&2
                  exit 1
                  ;;
              esac
            done
            IFS=$old_ifs
          }

          # Plain builds emit neither disk cache nor remote socket flags and
          # keep offline repository download prevention enabled.
          grep -Fxq -- 'common --repository_disable_download' ${plainProbe}/bazelrc
          if grep -Eq -- '--disk_cache=|--remote_cache=|--remote_executor=' ${plainProbe}/bazelrc; then
            echo "plain mkBazelPackage unexpectedly configured a cache/remote backend" >&2
            cat ${plainProbe}/bazelrc >&2
            exit 1
          fi

          # Hermetic startup and build flags.
          for expected_flag in \
            --nosystem_rc \
            --nohome_rc \
            --incompatible_strict_action_env \
            --sandbox_block_path=/bin/sh \
            --action_env=LANG=C \
            --action_env=LC_ALL=C \
            --action_env=TZ=UTC \
            --action_env=SOURCE_DATE_EPOCH=1 \
            --host_action_env=LANG=C \
            --host_action_env=LC_ALL=C \
            --host_action_env=TZ=UTC \
            --host_action_env=SOURCE_DATE_EPOCH=1
          do
            grep -Fxq -- "$expected_flag" ${plainProbe}/args || {
              echo "missing expected hermetic Bazel flag: $expected_flag" >&2
              cat ${plainProbe}/args >&2
              exit 1
            }
          done

          # Immutable /nix/store paths for --linkopt, --host_linkopt, and --shell_executable
          # (never $TMPDIR or /build).
          linkopt_line=$(grep -E '^build --linkopt=-L' ${plainProbe}/bazelrc)
          host_linkopt_line=$(grep -E '^build --host_linkopt=-L' ${plainProbe}/bazelrc)
          case "$linkopt_line" in
            'build --linkopt=-L/nix/store/'*-bazel-rust-link-libs) ;;
            *)
              echo "unexpected --linkopt line: $linkopt_line" >&2
              exit 1
              ;;
          esac
          case "$host_linkopt_line" in
            'build --host_linkopt=-L/nix/store/'*-bazel-rust-link-libs) ;;
            *)
              echo "unexpected --host_linkopt line: $host_linkopt_line" >&2
              exit 1
              ;;
          esac

          shell_exec=$(sed -n 's/^--shell_executable=//p' ${plainProbe}/args)
          case "$shell_exec" in
            /nix/store/*-bash-with-path/bin/bash-with-path) ;;
            *)
              echo "unexpected --shell_executable path: $shell_exec" >&2
              exit 1
              ;;
          esac

          if grep -Eq -- '/build/|/tmp/' ${plainProbe}/args; then
            # Only --output_base and --output_user_root should live under $TMPDIR.
            non_output_tmp=$(grep -E '/build/|/tmp/' ${plainProbe}/args | grep -Ev '^--output_(base|user_root)=' || true)
            if [ -n "$non_output_tmp" ]; then
              echo "unexpected mutable temp path in Bazel args: $non_output_tmp" >&2
              exit 1
            fi
          fi

          # bash-with-path must lock PATH strictly to Nix store paths with no $PATH fallback.
          if grep -Eq ':\$PATH|\$\{PATH\}|\$PATH' ${plainProbe}/bash-with-path; then
            echo "bash-with-path unexpectedly falls back to ambient PATH" >&2
            cat ${plainProbe}/bash-with-path >&2
            exit 1
          fi
          wrapper_path=$(sed -n "s/^export PATH='\(.*\)'$/\1/p" ${plainProbe}/bash-with-path)
          assert_nix_only_path "bash-with-path" "$wrapper_path"

          # Outer build PATH, --repo_env=PATH, --action_env=PATH, --host_action_env=PATH,
          # --repo_env=BAZEL_SH, and LD_LIBRARY_PATH must all be strictly Nix store paths.
          assert_nix_only_path "outer build" "$(cat ${plainProbe}/path)"
          assert_nix_only_path "--repo_env=PATH" "$(sed -n 's/^--repo_env=PATH=//p' ${plainProbe}/args)"
          assert_nix_only_path "--action_env=PATH" "$(sed -n 's/^--action_env=PATH=//p' ${plainProbe}/args)"
          assert_nix_only_path "--host_action_env=PATH" "$(sed -n 's/^--host_action_env=PATH=//p' ${plainProbe}/args)"

          repo_bazel_sh=$(sed -n 's/^--repo_env=BAZEL_SH=//p' ${plainProbe}/args)
          case "$repo_bazel_sh" in
            /nix/store/*/bin/bash) ;;
            *)
              echo "unexpected --repo_env=BAZEL_SH: $repo_bazel_sh" >&2
              exit 1
              ;;
          esac

          action_ld=$(sed -n 's/^--action_env=LD_LIBRARY_PATH=//p' ${plainProbe}/args)
          host_action_ld=$(sed -n 's/^--host_action_env=LD_LIBRARY_PATH=//p' ${plainProbe}/args)
          assert_nix_only_path "--action_env=LD_LIBRARY_PATH" "$action_ld"
          assert_nix_only_path "--host_action_env=LD_LIBRARY_PATH" "$host_action_ld"

          # Action-key stability: linkopt paths match across plain, disk-cache,
          # remote-cache, and remote-exec modes.
          for probe in ${diskCacheProbe} ${remoteCacheProbe} ${remoteExecProbe}; do
            grep -Fxq -- "$linkopt_line" "$probe/bazelrc"
            grep -Fxq -- "$host_linkopt_line" "$probe/bazelrc"
          done

          # Disk cache mode sets --disk_cache without remote endpoints.
          grep -Fxq -- 'build --disk_cache=/aos-build-cache/bazel' ${diskCacheProbe}/bazelrc
          if grep -Eq -- '--remote_cache=|--remote_executor=' ${diskCacheProbe}/bazelrc; then
            echo "disk-cache mkBazelPackage unexpectedly configured remote endpoints" >&2
            cat ${diskCacheProbe}/bazelrc >&2
            exit 1
          fi

          # Remote cache mode uses unix:// without remote execution.
          grep -Fxq -- 'build --remote_cache=unix:///tmp/aos-bazel-remote-cache.sock' ${remoteCacheProbe}/bazelrc
          if grep -Eq -- '--remote_executor=|--spawn_strategy=remote' ${remoteCacheProbe}/bazelrc; then
            echo "remote-cache mode unexpectedly enabled remote execution" >&2
            cat ${remoteCacheProbe}/bazelrc >&2
            exit 1
          fi

          # Remote exec mode enables both remote_cache, remote_executor, and remote,standalone fallback.
          grep -Fxq -- 'build --remote_cache=unix:///tmp/aos-bazel-remote-exec.sock' ${remoteExecProbe}/bazelrc
          grep -Fxq -- 'build --remote_executor=unix:///tmp/aos-bazel-remote-exec.sock' ${remoteExecProbe}/bazelrc
          grep -Fxq -- 'build --spawn_strategy=remote,standalone' ${remoteExecProbe}/bazelrc

          mkdir -p "$out"
          echo PASS > "$out/result"
        '';
      }
    ];
  }
