##! aos-hub-e2e — launcher that exercises the native hub against a real Nix client.
##!
##! The sibling `aos-hub-worker-do-e2e` boots the deployed *Worker* (wasm) under
##! workerd+miniflare and asserts the cache read surface. This is its **native**
##! counterpart: it runs the from-source `aos-hub` binary as a real HTTP server
##! and drives the unified cache read path with the actual `nix` client —
##! `nix copy --from http://<hub>/<cache>` — so the wire contract a substituter
##! depends on (generated `nix-cache-info`, `<hash>.narinfo`, ranged `nar/<file>`
##! reads, NarHash validation) is proven against the same `cache_serve` /
##! `fetch_stream` path the cargo router tests drive in-process.
##!
##! ```text
##! aos-hub init / org / binding / cache create                  (CLI-driven setup)
##! nix copy --to file://seed <path>                             (real Nix produces a cache)
##! aos-hub serve --listen 127.0.0.1:PORT                        (native server)
##! GET /<cache>/nix-cache-info                  -> 200 StoreDir  (generated)
##! GET /<cache>/<hash>.narinfo                  -> 200           (passthrough)
##! GET /<cache>/nar/<file>  Range: bytes=0-3    -> 206           (native streaming range)
##! nix copy --from http://127.0.0.1:PORT/<cache> <path>         (real Nix round-trips + verifies NarHash)
##! ```
##!
##! ## Why a launcher (not a pure check)
##!
##! Like `aos-hub-worker-do-e2e` and the fleet VM tests, this drives a real `nix`
##! daemon and binds a TCP port, neither of which the hermetic Nix build sandbox
##! provides. The derivation builds a launcher in-sandbox (every path it `exec`s
##! is a baked store path); the aos test harness / CI runs
##! `$out/bin/aos-hub-e2e` on a real host, outside the sandbox.
{
  lib,
  mkDerivation,
  aos,
  aos-hub,
  aos-system-image-e2e-fixture,
  nix,
  curl,
  coreutils,
  diffutils,
  grep,
  jq,
  bash,
  iproute2,
}: let
  e2eScript =
    builtins.replaceStrings
    [
      "@bash@"
      "@coreutils@"
      "@diffutils@"
      "@grep@"
      "@jq@"
      "@curl@"
      "@nix@"
      "@aos@"
      "@aosHub@"
      "@aosSystemImageE2eFixture@"
    ]
    [
      "${bash}"
      "${coreutils}"
      "${diffutils}"
      "${grep}"
      "${jq}"
      "${curl}"
      "${nix}"
      "${aos}"
      "${aos-hub}"
      "${aos-system-image-e2e-fixture}"
    ]
    (builtins.readFile ./aos-hub-e2e.sh);
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxBuildInput;
    pname = "aos-hub-e2e";
    version = "0.1.0";

    # The launcher `exec`s these store paths at runtime, so they must survive the
    # scrub phase (which nukes any store ref not reachable from a runtime dep).
    runtimeDeps = [aos aos-hub aos-system-image-e2e-fixture nix curl coreutils diffutils grep jq bash];

    E2E_SCRIPT = e2eScript;

    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin"
          printf '%s' "$E2E_SCRIPT" > "$out/bin/aos-hub-e2e"
          chmod +x "$out/bin/aos-hub-e2e"
        '';
      }
    ];

    meta = {
      description = "Launcher: assert native Hub cache and signed system-image end-to-end consumer flows";
      homepage = "https://github.com/andyl/andyl-os";
      license = "MIT";
    };

    checks = {
      testing,
      self,
      ...
    }: {
      live-native-image-topology = testing.mkVMTest {
        name = "aos-hub-e2e-live";
        rootfsDeps = [self iproute2];
        memory = 2048;
        testScript = ''
          ${nix}/bin/nix-store --load-db < /usr/lib/aos/nix-registration
          export NIX_REMOTE=""
          ${iproute2}/sbin/ip link set lo up
          ${self}/bin/aos-hub-e2e
        '';
      };
    };
  }
