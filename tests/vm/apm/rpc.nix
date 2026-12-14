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
          cp ${./_rpc-build-fixture.c} builder.c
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
  aosServeHelpers = builtins.readFile ./_aos-serve-helpers.bash;
  rpcHelpers = builtins.readFile ./_rpc/_helpers.bash;

  mkRpcTest = {
    name,
    script,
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
        + aosServeHelpers
        + "\n"
        + rpcHelpers
        + "\n"
        + builtins.readFile script
        + "\n${entrypoint}\n";
    };
in {
  rpc-cache-query-missing = mkRpcTest {
    name = "rpc-cache-query-missing";
    script = ./_rpc/_cache.bash;
    entrypoint = "run_rpc_cache_query_missing";
  };

  rpc-cache-upload-download = mkRpcTest {
    name = "rpc-cache-upload-download";
    script = ./_rpc/_cache.bash;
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
    script = ./_rpc/_build-stream.bash;
    entrypoint = "run_rpc_build_stream";
  };

  rpc-auth-token = mkRpcTest {
    name = "rpc-auth-token";
    script = ./_rpc/_auth-and-gc.bash;
    entrypoint = "run_rpc_auth_token";
  };

  rpc-gc = mkRpcTest {
    name = "rpc-gc";
    script = ./_rpc/_auth-and-gc.bash;
    entrypoint = "run_rpc_gc";
  };
}
