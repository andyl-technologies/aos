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
        script =
          ''
            PLAIN_PROBE="${plainProbe}"
            DISK_CACHE_PROBE="${diskCacheProbe}"
            REMOTE_CACHE_PROBE="${remoteCacheProbe}"
            REMOTE_EXEC_PROBE="${remoteExecProbe}"
          ''
          + builtins.readFile ./_bazel-local-backend.bash;
      }
    ];
  }
