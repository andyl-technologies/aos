# tests/vm/apm/rpc.nix -- ConnectRPC server/client tests
#
# Five headless VM tests exercising the ConnectRPC service layer:
#   rpc-cache-query-missing    -- CacheService.QueryMissing
#   rpc-cache-upload-download  -- CacheService upload + download
#   rpc-build-stream           -- BuildService.Build streaming events
#   rpc-auth-token             -- AuthService.GetToken + JWT auth flow
#   rpc-gc                     -- GcService.Collect
{
  testing,
  self,
  pkgs,
}: let
  fixtures = import ./fixtures.nix {
    inherit pkgs;
    aosPkg = self;
  };
  inherit (fixtures) nixRuntimeDeps nixLibPath;

  rpcBuildFixtureBuilder = pkgs.mkDerivation {
    pname = "rpc-build-log-fixture-builder";
    version = "1.0.0";
    src = null;
    phases = [
      {
        name = "build";
        script = ''
          cat > builder.c <<'CEOF'
          #include <errno.h>
          #include <stdio.h>
          #include <stdlib.h>
          #include <string.h>
          #include <sys/stat.h>

          static int mkdir_if_missing(const char *path) {
            if (mkdir(path, 0755) == 0 || errno == EEXIST) {
              return 0;
            }
            fprintf(stderr, "mkdir %s: %s\n", path, strerror(errno));
            return 1;
          }

          int main(int argc, char **argv) {
            const char *out = getenv("out");
            const char *bash = argc > 1 ? argv[1] : NULL;
            char bin_dir[4096];
            char exe_path[4096];

            if (out == NULL || out[0] == '\0') {
              fputs("missing out environment variable\n", stderr);
              return 1;
            }
            if (bash == NULL || bash[0] == '\0') {
              fputs("missing bash store path argument\n", stderr);
              return 1;
            }

            fputs("rpc build fixture: configure\n", stderr);
            fputs("rpc build fixture: carriage-before", stderr);
            fputs("\rrpc build fixture: carriage-after\r\n", stderr);
            for (int i = 0; i < 256; i++) {
              fputc('x', stderr);
            }
            fputc('\n', stderr);
            fputs("rpc build fixture: eof-tail-without-newline", stderr);

            if (snprintf(bin_dir, sizeof(bin_dir), "%s/bin", out) >= (int)sizeof(bin_dir) ||
                snprintf(exe_path, sizeof(exe_path), "%s/rpc-build-log-fixture", bin_dir) >= (int)sizeof(exe_path)) {
              fputs("output path too long\n", stderr);
              return 1;
            }

            if (mkdir_if_missing(out) != 0 || mkdir_if_missing(bin_dir) != 0) {
              return 1;
            }

            FILE *exe = fopen(exe_path, "w");
            if (exe == NULL) {
              fprintf(stderr, "open %s: %s\n", exe_path, strerror(errno));
              return 1;
            }
            fprintf(exe, "#!%s/bin/bash\nprintf 'rpc build fixture executed\\n'\n", bash);
            if (fclose(exe) != 0) {
              fprintf(stderr, "close %s: %s\n", exe_path, strerror(errno));
              return 1;
            }
            if (chmod(exe_path, 0755) != 0) {
              fprintf(stderr, "chmod %s: %s\n", exe_path, strerror(errno));
              return 1;
            }

            return 0;
          }
          CEOF
          mkdir -p "$out/bin"
          cc builder.c -o "$out/bin/rpc-build-log-fixture-builder"
        '';
      }
    ];
  };

  toolExports = ''
    IPROUTE2_BIN="${pkgs.iproute2}/sbin/ip"
    SQLITE_BIN="${pkgs.sqlite}/bin/sqlite3"
    SOCAT_BIN="${pkgs.socat}/bin/socat"
    JQ_BIN="${pkgs.jq}/bin/jq"
    CURL_BIN="${pkgs.curl}/bin/curl"
    GREP_BIN="${pkgs.grep}/bin/grep"
    NIX_STORE_BIN="${pkgs.nix}/bin/nix-store"
    NIX_INSTANTIATE_BIN="${pkgs.nix}/bin/nix-instantiate"
    SHA256SUM_BIN="${pkgs.coreutils}/bin/sha256sum"
    STAT_BIN="${pkgs.coreutils}/bin/stat"
    CUT_BIN="${pkgs.coreutils}/bin/cut"
    CAT_BIN="${pkgs.coreutils}/bin/cat"
    TAIL_BIN="${pkgs.coreutils}/bin/tail"
    AOS_BIN="${self}/bin/aos"
    NIX_LIB_PATH="${nixLibPath}"
  '';

  serverDeps =
    [
      self
      pkgs.curl
      pkgs.coreutils
      pkgs.socat
      pkgs.jq
      pkgs.sqlite
      pkgs.iproute2
      pkgs.grep
    ]
    ++ nixRuntimeDeps;

  buildStreamDeps = serverDeps ++ [rpcBuildFixtureBuilder];
  rpcBody = builtins.readFile ./_rpc.bash;

  mkRpcTest = {
    name,
    entrypoint,
    rootfsDeps ? serverDeps,
    memory ? 1024,
    extraExports ? "",
  }:
    testing.mkVMTest {
      inherit name rootfsDeps memory;
      testScript =
        ''
          ${toolExports}
          ${extraExports}
        ''
        + rpcBody
        + "\n${entrypoint}\n";
    };
in {
  rpc-cache-query-missing = mkRpcTest {
    name = "rpc-cache-query-missing";
    entrypoint = "run_rpc_cache_query_missing";
  };

  rpc-cache-upload-download = mkRpcTest {
    name = "rpc-cache-upload-download";
    entrypoint = "run_rpc_cache_upload_download";
  };

  rpc-build-stream = mkRpcTest {
    name = "rpc-build-stream";
    rootfsDeps = buildStreamDeps;
    memory = 2048;
    extraExports = ''
      BASH_STORE="${pkgs.bash}"
      RPC_BUILD_FIXTURE_BUILDER="${rpcBuildFixtureBuilder}"
    '';
    entrypoint = "run_rpc_build_stream";
  };

  rpc-auth-token = mkRpcTest {
    name = "rpc-auth-token";
    entrypoint = "run_rpc_auth_token";
  };

  rpc-gc = mkRpcTest {
    name = "rpc-gc";
    entrypoint = "run_rpc_gc";
  };
}
