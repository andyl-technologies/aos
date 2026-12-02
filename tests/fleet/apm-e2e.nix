# tests/fleet/apm-e2e.nix — End-to-end fleet test for apm + registry + cache.
#
# Two machines:
#   server (192.168.50.11): aos-registry-server package — git daemon on
#                            :9418, aos serve on :15000. Bootstrap socket
#                            on /run/aos-registry-server/bootstrap.sock.
#   client (192.168.50.10): relies on modules/base/apm.nix for `apm`
#                            and friends.
#
# The test drives the full apm flow over the fleet's multicast L2:
#   1. Server stands up; both units active; cache responds.
#   2. Server-side setup: real evaluated package testpkg-1.0.0 and its native
#      companions are pushed to `aos serve`, published into a signed registry
#      pointing `[caches]` at `http://server:15000/default`, released on
#      channel `stable`, and pushed to gitd.
#   3. Client: `apm registry add --trust-key` over `git://server:9418/test-reg`.
#   4. Client: `apm update` — git fetch verifies and extracts the release.
#   5. Client: `apm install testpkg` — NAR and native envelopes are fetched
#      from `aos serve` and materialized in the store and user profile.
{
  lib,
  mkSystem,
  pkgs,
  systems,
}: let
  serverWithRegistry = mkSystem [
    ../../systems/server-test.nix
    {
      aos.packages.aos-registry-server = {
        package = pkgs.aos-registry-server;
        bundle = true;
      };
    }
  ];

  mkFixturePackage = import ./_fixture-package.nix {inherit lib pkgs;};
  testPkg = mkFixturePackage {
    pname = "testpkg";
    version = "1.0.0";
    description = "Fleet test package";
    script = ''
      mkdir -p "$out/bin"
      printf '%s\n%s\n' '#!/bin/sh' 'echo "testpkg 1.0.0"' > "$out/bin/testpkg"
      chmod +x "$out/bin/testpkg"
    '';
  };
  testPkgPublication = import ./_container-publication-project.nix {
    inherit lib pkgs;
    packages = {
      testpkg = testPkg;
    };
  };
  testPkgClosureInfo = lib.build.closureInfo {inherit pkgs;} {
    rootPaths = [
      testPkg
      testPkgPublication.project
    ];
    pname = "apm-e2e-closure-info";
  };

  storePath = builtins.toString testPkg;
  deploymentPath = builtins.toString testPkg.deploymentArtifact;
  documentationPath = builtins.toString testPkg.documentationArtifact;
  testPkgStoreHash = builtins.substring 0 32 (baseNameOf storePath);
  serverStoreRoot = "/var/lib/aos-registry-server/store-root";
in {
  name = "apm-e2e";
  timeout = 900;
  bootTimeout = 600;
  systemReadyTimeout = 300;

  machines = {
    # Lexicographic order -> client=192.168.50.10, server=192.168.50.11.
    client = {
      system = systems.server-test;
    };

    server = {
      system = serverWithRegistry;
      hostStoreMount = true;
      extraClosures = [pkgs.aos.apr];
      packages = ["aos-registry-server"];
      metadata."host.nix" = ''
        {
          aos.networking.hostName = "server";
          aos.apm.desiredPackages = ["aos-registry-server"];
          "aos-registry-server".enable = true;
        }
      '';
    };
  };

  testScript =
    # python
    ''
      import shlex
      import textwrap

      # -- 1. Server units up; cache reachable from client over L2 -----------
      server.wait_for_unit("aos-registry-server-gitd.service", timeout=60)
      server.wait_for_unit("aos-registry-server-cache.service", timeout=60)
      client.wait_until_succeeds(
          "curl -sf --max-time 5 http://server:15000/default/nix-cache-info",
          timeout=60,
      )

      # -- 2. Pre-condition: store path absent on client before install ------
      client.fail("test -e ${storePath}", timeout=120)

      # -- 3. Server-side seeding --------------------------------------------
      server.succeed(textwrap.dedent(f"""
          set -euo pipefail
          export HOME=/var/tmp/apm-e2e-home
          export PATH=${pkgs.git}/bin:${pkgs.nix}/bin:$PATH
          export NIX_REMOTE=""
          export NIX_CONF_DIR=/var/tmp/nix-conf
          export GIT_AUTHOR_NAME='AOS test' GIT_AUTHOR_EMAIL=test@aos
          export GIT_COMMITTER_NAME='AOS test' GIT_COMMITTER_EMAIL=test@aos
          export AOS_ROOT=${serverStoreRoot}
          mkdir -p "$HOME" "$NIX_CONF_DIR"
          printf 'experimental-features = nix-command\\nsandbox = false\\n' \\
            > "$NIX_CONF_DIR/nix.conf"

          # 3.1 Expose the host-built fixture closure read-only at canonical
          # /nix/store paths and register it in the local Nix DB for `apr publish`.
          mkdir -p /run/aos-host-store
          if ! ${pkgs.util-linux}/bin/mountpoint -q /run/aos-host-store; then
            ${pkgs.util-linux}/bin/mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,ro \\
              aos-host-store /run/aos-host-store
          fi
          closure=/run/aos-host-store/$(basename ${testPkgClosureInfo})
          test -r "$closure/registration"
          while IFS= read -r path; do
            if test ! -e "$path"; then
              source_path="/run/aos-host-store/$(basename "$path")"
              if test -L "$source_path"; then
                ln -s "$(readlink "$source_path")" "$path"
              elif test -d "$source_path"; then
                mkdir "$path"
                ${pkgs.util-linux}/bin/mount --bind "$source_path" "$path"
              elif test -f "$source_path"; then
                touch "$path"
                ${pkgs.util-linux}/bin/mount --bind "$source_path" "$path"
              fi
            fi
          done < "$closure/store-paths"
          ${pkgs.nix}/bin/nix-store --load-db < "$closure/registration"
          ${pkgs.nix}/bin/nix-store --check-validity ${storePath}

          # 3.2 Seed the cache server's isolated store directory, DB, and `bin/`
          # view roots for testpkg and its native companion artifacts, then
          # verify `aos cache push` against the authenticated bootstrap token.
          mkdir -p "$AOS_ROOT/store" "$AOS_ROOT/gcroots/default/bin" "$AOS_ROOT/var/nix/db"
          for artifact in ${storePath} ${deploymentPath} ${documentationPath}; do
            base=$(basename "$artifact")
            hash=$(printf '%s' "$base" | cut -d- -f1)
            cp -a "$artifact" "$AOS_ROOT/store/$base"
            NAR_TMP=$(mktemp)
            ${pkgs.nix}/bin/nix-store --dump "$artifact" > "$NAR_TMP"
            NAR_HASH=$(sha256sum "$NAR_TMP" | awk '{{print $1}}')
            NAR_SIZE=$(stat -c %s "$NAR_TMP")
            rm -f "$NAR_TMP"
            sqlite3 "$AOS_ROOT/var/nix/db/db.sqlite" \\
              "INSERT OR REPLACE INTO ValidPaths (path, hash, registrationTime, narSize, ultimate, sigs, ca) VALUES ('$AOS_ROOT/store/$base', 'sha256:$NAR_HASH', 1000000, $NAR_SIZE, 1, ''', 'fixed:r:sha256:$NAR_HASH');"
            ln -sfn "$AOS_ROOT/store/$base" "$AOS_ROOT/gcroots/default/bin/$hash"
          done
          for artifact in ${storePath} ${deploymentPath} ${documentationPath}; do
            base=$(basename "$artifact")
            for ref in $(${pkgs.nix}/bin/nix-store -q --references "$artifact"); do
              ref_base=$(basename "$ref")
              sqlite3 "$AOS_ROOT/var/nix/db/db.sqlite" \\
                "INSERT OR IGNORE INTO Refs (referrer, reference) SELECT r.id, t.id FROM ValidPaths r, ValidPaths t WHERE r.path = '$AOS_ROOT/store/$base' AND t.path = '$AOS_ROOT/store/$ref_base';"
            done
          done
          cache_owner=$(id -u aos-gitd):$(id -g aos-gitd)
          ${pkgs.coreutils}/bin/chown -R "$cache_owner" \\
            "$AOS_ROOT/store" "$AOS_ROOT/var/nix" "$AOS_ROOT/gcroots"

          # 3.3 Mint provisioning token via the bootstrap socket and push.
          for _ in $(seq 1 40); do
            if test -S /run/aos-registry-server/bootstrap.sock \\
              && curl -sf --max-time 2 http://127.0.0.1:15000/default/nix-cache-info >/dev/null; then
              break
            fi
            sleep 0.5
          done
          RESP=$(echo '{{"action":"create","views":["default"],"permissions":["read","build","gc"]}}' \\
            | socat - UNIX-CONNECT:/run/aos-registry-server/bootstrap.sock)
          PROV=$(echo "$RESP" | jq -r '.data.token')
          [ -n "$PROV" ] && [ "$PROV" != "null" ] || {{ echo "FAIL: no PROV token" >&2; exit 1; }}

          for artifact in ${storePath} ${deploymentPath} ${documentationPath}; do
            env -u AOS_ROOT ${pkgs.aos}/bin/aos cache push "$artifact" \\
              --to http://127.0.0.1:15000/default --token "$PROV" 2>&1
          done
          curl -sf "http://127.0.0.1:15000/default/${testPkgStoreHash}.narinfo" | grep -q '^NarHash:'

          # 3.4 Cross-failing tripwire for the deferred put_nar bug.
          PUSHER_ROOT=/tmp/tripwire-root
          mkdir -p "$PUSHER_ROOT/store" "$PUSHER_ROOT/var/nix/db"
          cp "$AOS_ROOT/var/nix/db/db.sqlite" "$PUSHER_ROOT/var/nix/db/db.sqlite"
          BIG=$PUSHER_ROOT/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-bigpkg-1.0
          mkdir -p "$BIG/share"
          dd if=/dev/urandom of="$BIG/share/blob" bs=1M count=2 status=none
          sqlite3 "$PUSHER_ROOT/var/nix/db/db.sqlite" \\
            "INSERT INTO ValidPaths (path, hash, registrationTime, narSize, ultimate, sigs) VALUES ('$BIG', 'sha256:0000000000000000000000000000000000000000000000000000000000000002', 2100000, 4096, 1, ''');"
          if AOS_ROOT=$PUSHER_ROOT ${pkgs.aos}/bin/aos cache push "$BIG" \\
              --to http://127.0.0.1:15000/default --token "$PROV" \\
              --batch-threshold 0 2>&1; then
            echo "CROSS-FAIL FIRED: aos cache push --batch-threshold 0 unexpectedly succeeded." >&2
            exit 1
          fi
          echo "Cross-failing put_nar assertion held — push still fails as expected."

          # 3.5 Create a signed registry pointing `[caches]` at `aos serve`,
          # publish testpkg with its native deployment envelope, release on
          # channel `stable`, and push to the gitd origin.
          unset AOS_ROOT
          KEYGEN=$(${pkgs.aos.apr}/bin/apr keys generate release --registry test-reg 2>&1)
          printf '%s\\n' "$KEYGEN"
          PUBKEY=$(printf '%s\\n' "$KEYGEN" | awk '/Public key:/ {{print $NF; exit}}')
          test -n "$PUBKEY"
          printf '%s\\n' "$PUBKEY" > /tmp/test-reg.pub
          KEY=$HOME/.config/apm/keys/test-reg-release.key
          ${pkgs.aos.apr}/bin/apr create test-reg --trust-key "$PUBKEY" --trust-key-id release --key "$KEY"
          mkdir -p "$HOME/.config/apm/registries.d"
          printf '[registry]\\nname = "test-reg"\\nurl = "file://%s/.local/share/apm/registries/test-reg"\\n\\n[registry.signing_keys]\\nrelease = "%s"\\n' \\
            "$HOME" "$KEY" > "$HOME/.config/apm/registries.d/test-reg.toml"
          WORK_REG=$HOME/.local/share/apm/registries/test-reg
          printf '\\n[caches]\\nendpoint = "http://server:15000/default"\\n' >> "$WORK_REG/registry.toml"
          git -C "$WORK_REG" add registry.toml
          git -C "$WORK_REG" commit -m 'configure binary cache endpoint'

          (cd ${testPkgPublication.project} && ${pkgs.aos.apr}/bin/apr publish ${storePath} \\
            --registry test-reg --key-id release)
          ${pkgs.aos.apr}/bin/apr release 1.0.0 --registry test-reg --key-id release \\
            --channel stable --init-channel

          DEFAULT_BRANCH=$(git -C "$WORK_REG" symbolic-ref --short HEAD)
          REG_DIR=/var/lib/aos-registry-server/registries/test-reg
          git init --bare --object-format=sha256 "$REG_DIR"
          git -C "$REG_DIR" symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
          git -C "$WORK_REG" remote add origin "$REG_DIR"
          git -C "$WORK_REG" push origin --mirror
          git -C "$REG_DIR" symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
          git_owner=$(id -u aos-gitd):$(id -g aos-gitd)
          ${pkgs.coreutils}/bin/chown -R "$git_owner" "$REG_DIR"
      """), timeout=300)

      # -- 4. Client adds the signed registry and syncs ----------------------
      trust_key = server.succeed("cat /tmp/test-reg.pub").strip()
      client.succeed(
          f"HOME=/tmp USER=apmfleet ${pkgs.aos.apm}/bin/apm registry add "
          f"git://server:9418/test-reg --name test-reg --tag 1.0.0 --trust-key {shlex.quote(trust_key)}",
          timeout=120,
      )
      try:
          client.succeed(
              "HOME=/tmp USER=apmfleet ${pkgs.aos.apm}/bin/apm update --registry test-reg",
              timeout=120,
          )
      except Exception:
          print(server.succeed(
              "journalctl -u aos-registry-server-gitd.service -n 80 --no-pager",
              timeout=60,
          ))
          raise
      client.succeed(
          "test -f /tmp/.local/share/apm/remote/test-reg/packages/t/testpkg.toml"
      )

      # -- 5. Install pulls the NAR from the server's cache ------------------
      client.succeed(
          "! HOME=/tmp USER=apmfleet NIX_REMOTE= ${pkgs.aos.apm}/bin/apm install testpkg --registry test-reg < /dev/null && "
          "HOME=/tmp USER=apmfleet NIX_REMOTE= ${pkgs.aos.apm}/bin/apm install --yes testpkg --registry test-reg && "
          "${pkgs.aos.apm}/bin/apm completions bash | grep -q '_apm'",
          timeout=240,
      )
      client.succeed("test -x ${storePath}/bin/testpkg")
      client.succeed(
          "PROFILE_BIN=/var/lib/profiles/per-user/apmfleet/current/bin/testpkg; "
          "test -x \"$PROFILE_BIN\" && \"$PROFILE_BIN\" | grep -qx 'testpkg 1.0.0'"
      )

      # -- 6. Server's cache logged at least one NAR fetch -------------------
      journal = server.succeed("journalctl -u aos-registry-server-cache --no-pager")
      assert "NAR streamed" in journal, (
          f"expected nar_handler log line, got: {journal!r}"
      )
      assert "hash=${testPkgStoreHash}" in journal, (
          f"expected log for testpkg's store hash, got: {journal!r}"
      )

      # -- 7. Idempotency: second sync exits clean ---------------------------
      try:
          client.succeed(
              "HOME=/tmp USER=apmfleet ${pkgs.aos.apm}/bin/apm update --registry test-reg",
              timeout=120,
          )
      except Exception:
          print(server.succeed(
              "journalctl -u aos-registry-server-gitd.service -n 80 --no-pager",
              timeout=60,
          ))
          raise

      # -- 8. Negative path: registry down -----------------------------------
      server.succeed("systemctl stop aos-registry-server-gitd.service")
      client.fail(
          "HOME=/tmp USER=apmfleet ${pkgs.aos.apm}/bin/apm update --registry test-reg",
          timeout=120,
      )
      client.succeed("curl -sf http://server:15000/default/nix-cache-info")
      server.succeed("systemctl start aos-registry-server-gitd.service")
    '';
}
