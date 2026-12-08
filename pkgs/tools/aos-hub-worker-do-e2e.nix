##! aos-hub-worker-do-e2e — run the deployed Worker under the from-source workerd
##! with a **real SQLite-backed `HubDb` Durable Object** and assert the
##! managed-registry and multipart-write invariants.
##!
##! The production system of record is the `HubDb` colocated-SQLite Durable
##! Object, reached over [`SqlDoBackend`](aos_hub_worker::sqldobackend). This
##! check drives **workerd directly** with a capnp config that sets `enableSql =
##! true` on the `HubDb` namespace, so the worker's create + read logic runs
##! against the genuine DO SQLite engine.
##!
##! It POSTs the `do-e2e`-gated bootstrap endpoint to install disposable
##! topology/authentication state and prove checked-batch rollback. Every
##! multipart request after that traverses the outer Worker, HubDb, Worker-to-
##! axum bridge, shared router/service, SqlDoBackend, and a feature-gated
##! SQLite-backed object-store adapter injected at the production storage-
##! provider boundary. It runs cache and registry multipart admission through
##! both flat and nested resource identities: eight simultaneous distinct
##! parts, an exact same-part retry, and a mismatched same-part rejection for
##! each identity. Finally, the driver checks the
##! live shared-API body boundary at 8 MiB and 8 MiB + 1, changes the operator cap
##! through the ordinary Connect API, and proves both single and multipart
##! writes honor that lower cap. The transcript must end with `PASS`.
##!
##! Open-source workerd cannot instantiate Cloudflare R2. Production R2 remains
##! covered by focused adapter tests; the e2e adapter proves provider dispatch,
##! persistence, routing, body limits, and multipart/database concurrency.
##!
##! ## Why a launcher (not a pure check)
##!
##! Workerd's tcmalloc reads
##! `/sys/devices/system/cpu/possible`, unavailable in the Nix build sandbox, so
##! workerd is run **outside** the sandbox: the derivation bakes the launcher and
##! the aos test harness / CI `exec`s `$out/bin/aos-hub-worker-do-e2e`.
{
  lib,
  mkDerivation,
  callPackage,
  aos,
  aos-system-image-e2e-fixture,
  coreutils,
  diffutils,
  grep,
  iproute2,
  nodejs,
  nix,
  workerd-source,
  bash,
}: let
  # The worker built with the `do-e2e` probe endpoint compiled in (never in the
  # production/default build). Built via `callPackage` with an explicit
  # `cargoFeatures` rather than `.override`, which the repo's wrapped
  # `mkDerivation` does not thread into a discovered package's function args.
  dist = callPackage ./aos-hub-worker-dist.nix {cargoFeatures = "do-e2e";};

  egressFixture = ./aos-hub-direct-egress-fixture.mjs;
  stateFixture = ./aos-hub-worker-state-fixture.mjs;
  removedManagementPaths = ../../crates/hub/aos-hub-native/tests/fixtures/removed-management-paths-v1.json;
  removedManagementPosts = ../../crates/hub/aos-hub-native/tests/fixtures/removed-management-posts-v1.json;
  ociProtocolTranscript = ../../crates/hub/aos-hub-native/tests/fixtures/oci-protocol-parity-v1.json;

  # The workerd config: a module worker (shim.mjs + index.wasm) with the six DO
  # classes, `enableSql = true` on the SQLite-backed `HubDb`, the direct-Fetch
  # outbound contract fixture, and the secrets/vars the DO reads. Open-source
  # workerd has no R2/KV/rate-limit
  # bindings, so the non-default build injects durable SQLite surface storage
  # and in-memory coordination at the production port boundaries. The compat
  # date matches the workerd build.
  workerCapnp = ./aos-hub-worker-do-e2e.capnp;

  # The driver: wait for workerd, bootstrap, and assert the live HTTP matrix.
  driver = builtins.toFile "aos-hub-do-e2e.mjs" (
    builtins.replaceStrings
    [
      "@ociProtocolTranscript@"
      "@removedManagementPaths@"
      "@removedManagementPosts@"
    ]
    [
      "${ociProtocolTranscript}"
      "${removedManagementPaths}"
      "${removedManagementPosts}"
    ]
    (builtins.readFile ./aos-hub-worker-do-e2e.mjs)
  );
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxBuildInput;
    pname = "aos-hub-worker-do-e2e";
    version = "0.1.0";

    runtimeDeps = [dist aos nix nodejs workerd-source bash coreutils diffutils grep aos-system-image-e2e-fixture];
    nukeRefsKeep = [workerCapnp driver egressFixture stateFixture];

    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin"
          cat > "$out/bin/aos-hub-worker-do-e2e" <<EOF
          #!${bash}/bin/bash
          # Run the deployed Worker under the from-source workerd with a real
          # SQLite-backed HubDb DO and assert the API/storage/write matrix. Must
          # run OUTSIDE the Nix sandbox: workerd's tcmalloc needs
          # /sys/devices/system/cpu, unavailable there.
          set -euo pipefail
          export PATH="${nix}/bin:${aos}/bin:${coreutils}/bin:${grep}/bin:$PATH"
          work="\$(mktemp -d)"
          WPID=""
          cleanup() {
            if test -n "\$WPID"; then
              kill -KILL "\$WPID" 2>/dev/null || true
              wait "\$WPID" 2>/dev/null || true
            fi
            rm -rf "\$work"
          }
          trap cleanup EXIT
          cp ${dist}/shim.mjs ${dist}/index.wasm "\$work/"
          cp ${egressFixture} "\$work/fixture.mjs"
          cp ${stateFixture} "\$work/state-fixture.mjs"
          cp ${workerCapnp} "\$work/worker.capnp"
          cp ${driver} "\$work/driver.mjs"
          ${aos-system-image-e2e-fixture}/bin/aos-system-image-e2e-fixture "\$work/producer"
          export AOS_HUB_E2E_IMAGE_FIXTURE="\$work/producer"
          cd "\$work"
          mkdir -p "\$work/do-storage"
          ${workerd-source}/bin/workerd serve worker.capnp > "\$work/workerd.log" 2>&1 &
          WPID=\$!
          if ! ${nodejs}/bin/node driver.mjs; then
            if kill -0 "\$WPID" 2>/dev/null; then
              echo "workerd remained alive during the failed probe"
              ${grep}/bin/grep -E '^(State|Threads|VmPeak|VmRSS):' "/proc/\$WPID/status" || true
              ${coreutils}/bin/cat "/proc/\$WPID/wchan" || true
              ${grep}/bin/grep -E ':(225F|2260) ' /proc/net/tcp /proc/net/tcp6 || true
            else
              wait "\$WPID" || echo "workerd exited with status \$?"
              WPID=""
            fi
            echo "=== workerd.log ==="
            cat "\$work/workerd.log" || true
            exit 1
          fi
          ${aos}/bin/aos --json image list \
            --hub http://127.0.0.1:8799 \
            --registry failure/images-public --channel stable \
            > "\$work/cli-images.json"
          ${grep}/bin/grep -q 'aos-e2e.img.zst' "\$work/cli-images.json"
          ${aos}/bin/aos image download \
            --hub http://127.0.0.1:8799 \
            --registry failure/images-public --channel stable --format raw \
            --output "\$work/worker-cli.img" >/dev/null
          ${diffutils}/bin/cmp "\$work/worker-cli.img" "\$(${coreutils}/bin/cat "\$work/producer/raw-path")"
          AOS_TOKEN="\$(${coreutils}/bin/cat "\$work/producer/worker-private-token")" \
            ${aos}/bin/aos image download \
            --hub http://127.0.0.1:8799 \
            --registry failure/images-private --channel stable --format qcow2 \
            --output "\$work/worker-private.qcow2" >/dev/null
          ${diffutils}/bin/cmp "\$work/worker-private.qcow2" "\$(${coreutils}/bin/cat "\$work/producer/qcow2-path")"
          echo "aos-hub-worker public and private CLI image bytes: PASS"
          EOF
          chmod +x "$out/bin/aos-hub-worker-do-e2e"
        '';
      }
    ];

    meta = {
      description = "Launcher: run the deployed aos-hub-worker under workerd and assert its HubDb, API, routing, and multipart matrix";
      homepage = "https://github.com/andyl/andyl-os";
      license = "MIT";
    };

    checks = {
      testing,
      self,
      ...
    }: {
      live-worker-topology = testing.mkVMTest {
        name = "aos-hub-worker-do-e2e-live";
        rootfsDeps = [self iproute2];
        memory = 4096;
        testScript = ''
          ${nix}/bin/nix-store --load-db < /usr/lib/aos/nix-registration
          export NIX_REMOTE=""
          ${iproute2}/sbin/ip link set lo up
          ${self}/bin/aos-hub-worker-do-e2e
        '';
      };
    };
  }
