# tests/fleet/apr-release-e2e.nix — End-to-end `apr release` over the fleet.
#
# Exercises the all-or-nothing `apr release` producer pipeline and a real
# consumer install across the fleet's multicast L2:
#
#   registry (192.168.50.11): aos-registry-server (gitd :9418) +
#     test-static-cache-server (:8000, serving /var/lib/test-static-cache-server).
#     The producer publishes an evaluated Nix package with its native
#     deployment envelope, `apr create`s a signed registry, and runs `apr release`
#     to stage + upload the static binary cache to the served directory,
#     advertise `[caches]`, initialize the signed `stable` channel, and sign the
#     release tag — then pushes the registry git to gitd so the consumer can
#     verify and sync it.
#   client (192.168.50.10): package-less. `apm registry add --trust-key` over
#     git://, then `apm install` pulls the NAR and native companion envelopes
#     from the HTTP-served static cache.
#
# A second release of the same closure asserts the remote-skip path: nothing is
# regenerated.
{
  lib,
  mkSystem,
  pkgs,
  systems,
}: let
  serverWithRegistry = mkSystem [
    ../../systems/server-test.nix
    {
      aos.packages =
        lib.genAttrs
        ["aos-registry-server" "test-static-cache-server"]
        (name: {
          package = pkgs.${name};
          bundle = true;
        });
    }
  ];

  # Real evaluated package with a native deployment envelope and zero store
  # runtime dependencies so client installation exercises the full native
  # admission path over HTTP static cache transfer.
  mkFixturePackage = import ./_fixture-package.nix {inherit lib pkgs;};
  relpkg = mkFixturePackage {
    pname = "relpkg";
    # Distinct from the registry release tags below so the test proves the
    # positional `<SEMVER>` sets only the registry release tag.
    version = "1.2.3";
    description = "apr release fleet fixture";
    script = ''
      mkdir -p "$out/bin"
      printf '%s\n%s\n' '#!/bin/sh' 'echo "relpkg 1.2.3"' > "$out/bin/relpkg"
      chmod +x "$out/bin/relpkg"
    '';
  };
  relpkgPublication = import ./_container-publication-project.nix {
    inherit lib pkgs;
    packages = {
      relpkg = relpkg;
    };
  };
  relpkgClosureInfo = lib.build.closureInfo {inherit pkgs;} {
    rootPaths = [
      relpkg
      pkgs.sqlite
      relpkgPublication.project
    ];
    pname = "apr-release-e2e-closure-info";
  };

  releaseTag = "1.0.0";
  secondReleaseTag = "2.0.0";
  storePath = builtins.toString relpkg;
in {
  name = "apr-release-e2e";
  timeout = 1200;
  bootTimeout = 600;
  systemReadyTimeout = 300;

  machines = {
    # Lexicographic order -> client=192.168.50.10, registry=192.168.50.11.
    client = {
      system = systems.server-test;
    };

    registry = {
      system = serverWithRegistry;
      hostStoreMount = true;
      extraClosures = [pkgs.aos.apr];
      packages = ["aos-registry-server" "test-static-cache-server"];
      metadata."host.nix" = ''
        {
          aos.networking.hostName = "registry";
          aos.apm.desiredPackages = ["aos-registry-server" "test-static-cache-server"];
          "aos-registry-server".enable = true;
          "test-static-cache-server".enable = true;
        }
      '';
      varSizeMiB = 4096;
    };
  };

  testScript =
    # python
    ''
      import shlex
      import textwrap

      # -- 1. Registry packages up; cache reachable from the client over L2 --
      registry.wait_for_unit("aos-registry-server-gitd.service", timeout=120)
      registry.wait_for_unit("test-static-cache-server.main.service", timeout=120)
      registry.succeed(
          "mkdir -p /var/lib/test-static-cache-server/sysreg-cache && "
          "chmod a+rX /var/lib/test-static-cache-server/sysreg-cache"
      )
      registry.wait_until_succeeds("systemctl is-active aos-host-store-seed.service", timeout=120)
      client.wait_until_succeeds(
          "curl -sf --max-time 5 http://registry:8000/sysreg-cache/ -o /dev/null", timeout=120
      )

      # Pre-condition: the package is absent on the client before install.
      client.fail("test -e ${storePath}", timeout=120)

      # -- 2. Producer: expose fixture closure, publish, and release ---------
      release = registry.succeed(textwrap.dedent(f"""
          set -euo pipefail
          exec 2>&1
          export HOME=/var/tmp/apr-release-home
          export PATH=${pkgs.git}/bin:${pkgs.nix}/bin:$PATH
          export NIX_REMOTE=""
          export GIT_AUTHOR_NAME=Test GIT_AUTHOR_EMAIL=test@test
          export GIT_COMMITTER_NAME=Test GIT_COMMITTER_EMAIL=test@test
          export NIX_CONF_DIR=/var/tmp/nix-conf
          mkdir -p "$HOME" "$NIX_CONF_DIR"
          printf 'experimental-features = nix-command\\nsandbox = false\\n' \\
            > "$NIX_CONF_DIR/nix.conf"

          mkdir -p /run/aos-host-store
          if ! ${pkgs.util-linux}/bin/mountpoint -q /run/aos-host-store; then
            ${pkgs.util-linux}/bin/mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,ro \\
              aos-host-store /run/aos-host-store
          fi
          closure=/run/aos-host-store/$(basename ${relpkgClosureInfo})
          test -r "$closure/registration"
          while IFS= read -r store_path; do
            if test ! -e "$store_path"; then
              source_path="/run/aos-host-store/$(basename "$store_path")"
              if test -L "$source_path"; then
                ln -s "$(readlink "$source_path")" "$store_path"
              elif test -d "$source_path"; then
                mkdir "$store_path"
                ${pkgs.util-linux}/bin/mount --bind "$source_path" "$store_path"
              elif test -f "$source_path"; then
                touch "$store_path"
                ${pkgs.util-linux}/bin/mount --bind "$source_path" "$store_path"
              fi
            fi
          done < "$closure/store-paths"
          ${pkgs.nix}/bin/nix-store --load-db < "$closure/registration"
          # Prune transitive `.drv` input refs so static cache generation
          # exports the published fixture and its direct derivation without
          # compressing compiler-bootstrap source trees inside the VM.
          ${pkgs.sqlite}/bin/sqlite3 /nix/var/nix/db/db.sqlite \\
            "DELETE FROM Refs WHERE referrer IN (SELECT id FROM ValidPaths WHERE path LIKE '%.drv');"
          ${pkgs.nix}/bin/nix-store --check-validity ${storePath}

          KEYGEN=$(${pkgs.aos.apr}/bin/apr keys generate release --registry relreg 2>&1)
          printf '%s\\n' "$KEYGEN"
          PUBKEY=$(printf '%s\\n' "$KEYGEN" | awk '/Public key:/ {{print $NF; exit}}')
          test -n "$PUBKEY"
          printf '%s\\n' "$PUBKEY" > /tmp/relreg.pub
          KEY=$HOME/.config/apm/keys/relreg-release.key
          ${pkgs.aos.apr}/bin/apr create relreg --trust-key "$PUBKEY" --trust-key-id release --key "$KEY"
          mkdir -p "$HOME/.config/apm/registries.d"
          printf '[registry]\\nname = "relreg"\\nurl = "file://%s/.local/share/apm/registries/relreg"\\n\\n[registry.signing_keys]\\nrelease = "%s"\\n' \\
            "$HOME" "$KEY" > "$HOME/.config/apm/registries.d/relreg.toml"
          REG_DIR=$HOME/.local/share/apm/registries/relreg
          DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
          ORIGIN=/var/lib/aos-registry-server/registries/relreg
          git init --bare --object-format=sha256 "$ORIGIN"
          git -C "$ORIGIN" symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
          git -C "$REG_DIR" remote add origin "$ORIGIN"

          (cd ${relpkgPublication.project} && ${pkgs.aos.apr}/bin/apr publish ${storePath} \\
            --registry relreg --key-id release)

          ${pkgs.aos.apr}/bin/apr release ${releaseTag} \\
            --registry relreg \\
            --key-id release \\
            --channel stable \\
            --init-channel \\
            --cache-url http://registry:8000/sysreg-cache \\
            --upload-url file:///var/lib/test-static-cache-server/sysreg-cache 2>&1
          chmod -R a+rX /var/lib/test-static-cache-server/sysreg-cache

          git -C "$REG_DIR" push origin --mirror
          git -C "$ORIGIN" symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
          git_owner=$(id -u aos-gitd):$(id -g aos-gitd)
          ${pkgs.coreutils}/bin/chown -R "$git_owner" "$ORIGIN"
      """), timeout=600)
      print("=== apr release output ===\n" + release)
      assert "Updated registry.toml [caches]" in release, release
      assert "Generated static cache:" in release, release
      assert "Released relreg ${releaseTag}" in release, release

      # Decoupling: registry release is tagged ${releaseTag}, while package
      # version stays ${relpkg.version}.
      relpkg_toml = registry.succeed(
          "cat /var/tmp/apr-release-home/.local/share/apm/registries/relreg/packages/r/relpkg.toml"
      )
      assert 'version = "${relpkg.version}"' in relpkg_toml, relpkg_toml
      assert 'version = "${releaseTag}"' not in relpkg_toml, relpkg_toml

      # The static cache landed at the served directory.
      registry.succeed("test -d /var/lib/test-static-cache-server/sysreg-cache/nar")
      target_url = "http://registry:8000/sysreg-cache/nix-cache-info"
      client.wait_until_succeeds(f"curl -sf --max-time 5 {target_url}", timeout=60)

      # -- 3. Consumer adds the signed registry and installs from the cache --
      trust_key = registry.succeed("cat /tmp/relreg.pub").strip()
      client.succeed(
          f"HOME=/tmp USER=relfleet ${pkgs.aos.apm}/bin/apm registry add "
          f"git://registry:9418/relreg --name relreg --tag ${releaseTag} --trust-key {shlex.quote(trust_key)}",
          timeout=120,
      )
      client.succeed(
          "HOME=/tmp USER=relfleet ${pkgs.aos.apm}/bin/apm update --registry relreg",
          timeout=120,
      )
      client.succeed(
          "HOME=/tmp USER=relfleet NIX_REMOTE= "
          "${pkgs.aos.apm}/bin/apm install --yes relpkg --registry relreg",
          timeout=240,
      )
      client.succeed("test -x ${storePath}/bin/relpkg")
      client.succeed(
          "PROFILE_BIN=/var/lib/profiles/per-user/relfleet/current/bin/relpkg; "
          "test -x \"$PROFILE_BIN\" && \"$PROFILE_BIN\" | grep -qx 'relpkg ${relpkg.version}'"
      )

      # The registry's static cache server logged a NAR GET from the client.
      journal = registry.succeed("journalctl -u test-static-cache-server.main.service --no-pager")
      assert "GET /sysreg-cache/nar/" in journal, journal

      # -- 4. Skip path: a second registry release over the same closure -----
      second = registry.succeed(textwrap.dedent("""
          set -euo pipefail
          exec 2>&1
          export HOME=/var/tmp/apr-release-home
          export PATH=${pkgs.git}/bin:${pkgs.nix}/bin:$PATH
          export NIX_REMOTE=""
          export GIT_AUTHOR_NAME=Test GIT_AUTHOR_EMAIL=test@test
          export GIT_COMMITTER_NAME=Test GIT_COMMITTER_EMAIL=test@test
          export NIX_CONF_DIR=/var/tmp/nix-conf
          ${pkgs.aos.apr}/bin/apr release ${secondReleaseTag} \\
            --registry relreg \\
            --key-id release \\
            --channel stable \\
            --count 256 \\
            --cache-url http://registry:8000/sysreg-cache \\
            --upload-url file:///var/lib/test-static-cache-server/sysreg-cache 2>&1
      """), timeout=300)
      print("=== second apr release output ===\n" + second)
      assert "Released relreg ${secondReleaseTag}" in second, second
      assert "Generated static cache: 0 narinfos, 0 NARs" in second, second
      assert "remote-skipped" in second, second
    '';
}
