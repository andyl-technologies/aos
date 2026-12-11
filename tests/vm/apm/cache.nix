# tests/vm/apm/cache.nix -- Binary cache push/pull/HTTP/integration/dedup/resume tests
#
# Five headless VM tests exercising the binary cache subsystem:
#   cache-push-pull        -- round-trip via file:// backend
#   cache-push-http        -- push to running aos serve, verify via HTTP GET
#   cache-registry-integration -- build -> push -> verify structure
#   cache-dedup            -- shared deps not re-downloaded
#   cache-resume           -- partial download recovery
{
  testing,
  self,
  pkgs,
}: let
  toolExports = ''
    IPROUTE2_BIN="${pkgs.iproute2}/sbin/ip"
    SQLITE_BIN="${pkgs.sqlite}/bin/sqlite3"
    SOCAT_BIN="${pkgs.socat}/bin/socat"
    JQ_BIN="${pkgs.jq}/bin/jq"
    CURL_BIN="${pkgs.curl}/bin/curl"
    GREP_BIN="${pkgs.grep}/bin/grep"
    FIND_BIN="${pkgs.findutils}/bin/find"
    NIX_STORE_BIN="${pkgs.nix}/bin/nix-store"
    SHA256SUM_BIN="${pkgs.coreutils}/bin/sha256sum"
    STAT_BIN="${pkgs.coreutils}/bin/stat"
    CUT_BIN="${pkgs.coreutils}/bin/cut"
    CAT_BIN="${pkgs.coreutils}/bin/cat"
    AOS_BIN="${self}/bin/aos"
  '';

  serverDeps = [
    self
    pkgs.curl
    pkgs.coreutils
    pkgs.socat
    pkgs.jq
    pkgs.sqlite
    pkgs.iproute2
    pkgs.grep
    pkgs.findutils
    pkgs.nix
  ];

  cacheBody = builtins.readFile ./_cache.bash;

  mkCacheTest = {
    name,
    entrypoint,
  }:
    testing.mkVMTest {
      inherit name;
      rootfsDeps = serverDeps;
      memory = 1024;
      testScript =
        toolExports
        + cacheBody
        + "\n${entrypoint}\n";
    };
in {
  cache-push-pull = mkCacheTest {
    name = "cache-push-pull";
    entrypoint = "run_cache_push_pull";
  };

  cache-push-http = mkCacheTest {
    name = "cache-push-http";
    entrypoint = "run_cache_push_http";
  };

  cache-registry-integration = mkCacheTest {
    name = "cache-registry-integration";
    entrypoint = "run_cache_registry_integration";
  };

  cache-dedup = mkCacheTest {
    name = "cache-dedup";
    entrypoint = "run_cache_dedup";
  };

  cache-resume = mkCacheTest {
    name = "cache-resume";
    entrypoint = "run_cache_resume";
  };
}
