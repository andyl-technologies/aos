# Fleet test script extracted from tests/fleet/apr-release-e2e.nix.
# Embedded via builtins.readFile after tool and store path exports.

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
client.fail(f"test -e {STORE_PATH}", timeout=120)

# -- 2. Producer: expose fixture closure, publish, and release ---------
release = registry.succeed(textwrap.dedent(f"""
    set -euo pipefail
    exec 2>&1
    export HOME=/var/tmp/apr-release-home
    export PATH={GIT_BIN}:{NIX_BIN}:$PATH
    export NIX_REMOTE=""
    export GIT_AUTHOR_NAME=Test GIT_AUTHOR_EMAIL=test@test
    export GIT_COMMITTER_NAME=Test GIT_COMMITTER_EMAIL=test@test
    export NIX_CONF_DIR=/var/tmp/nix-conf
    mkdir -p "$HOME" "$NIX_CONF_DIR"
    printf 'experimental-features = nix-command\\nsandbox = false\\n' \\
      > "$NIX_CONF_DIR/nix.conf"

    mkdir -p /run/aos-host-store
    if ! {MOUNTPOINT} -q /run/aos-host-store; then
      {MOUNT} -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,ro \\
        aos-host-store /run/aos-host-store
    fi
    closure=/run/aos-host-store/$(basename {RELPKG_CLOSURE_INFO})
    test -r "$closure/registration"
    while IFS= read -r store_path; do
      if test ! -e "$store_path"; then
        source_path="/run/aos-host-store/$(basename "$store_path")"
        if test -L "$source_path"; then
          ln -s "$(readlink "$source_path")" "$store_path"
        elif test -d "$source_path"; then
          mkdir "$store_path"
          {MOUNT} --bind "$source_path" "$store_path"
        elif test -f "$source_path"; then
          touch "$store_path"
          {MOUNT} --bind "$source_path" "$store_path"
        fi
      fi
    done < "$closure/store-paths"
    {NIX_STORE} --load-db < "$closure/registration"
    # Prune transitive `.drv` input refs so static cache generation
    # exports the published fixture and its direct derivation without
    # compressing compiler-bootstrap source trees inside the VM.
    {SQLITE3} /nix/var/nix/db/db.sqlite \\
      "DELETE FROM Refs WHERE referrer IN (SELECT id FROM ValidPaths WHERE path LIKE '%.drv');"
    {NIX_STORE} --check-validity {STORE_PATH}

    KEYGEN=$({APR} keys generate release --registry relreg 2>&1)
    printf '%s\\n' "$KEYGEN"
    PUBKEY=$(printf '%s\\n' "$KEYGEN" | awk '/Public key:/ {{print $NF; exit}}')
    test -n "$PUBKEY"
    printf '%s\\n' "$PUBKEY" > /tmp/relreg.pub
    KEY=$HOME/.config/apm/keys/relreg-release.key
    {APR} create relreg --trust-key "$PUBKEY" --trust-key-id release --key "$KEY"
    mkdir -p "$HOME/.config/apm/registries.d"
    printf '[registry]\\nname = "relreg"\\nurl = "file://%s/.local/share/apm/registries/relreg"\\n\\n[registry.signing_keys]\\nrelease = "%s"\\n' \\
      "$HOME" "$KEY" > "$HOME/.config/apm/registries.d/relreg.toml"
    REG_DIR=$HOME/.local/share/apm/registries/relreg
    DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
    ORIGIN=/var/lib/aos-registry-server/registries/relreg
    git init --bare --object-format=sha256 "$ORIGIN"
    git -C "$ORIGIN" symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
    git -C "$REG_DIR" remote add origin "$ORIGIN"

    (cd {RELPKG_PUBLICATION_PROJECT} && {APR} publish {STORE_PATH} \\
      --registry relreg --key-id release)

    {APR} release {RELEASE_TAG} \\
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
    {CHOWN} -R "$git_owner" "$ORIGIN"
"""), timeout=600)
print("=== apr release output ===\n" + release)
assert "Updated registry.toml [caches]" in release, release
assert "Generated static cache:" in release, release
assert f"Released relreg {RELEASE_TAG}" in release, release

# Decoupling: registry release is tagged RELEASE_TAG, while package
# version stays RELPKG_VERSION.
relpkg_toml = registry.succeed(
    "cat /var/tmp/apr-release-home/.local/share/apm/registries/relreg/packages/r/relpkg.toml"
)
assert f'version = "{RELPKG_VERSION}"' in relpkg_toml, relpkg_toml
assert f'version = "{RELEASE_TAG}"' not in relpkg_toml, relpkg_toml

# The static cache landed at the served directory.
registry.succeed("test -d /var/lib/test-static-cache-server/sysreg-cache/nar")
target_url = "http://registry:8000/sysreg-cache/nix-cache-info"
client.wait_until_succeeds(f"curl -sf --max-time 5 {target_url}", timeout=60)

# -- 3. Consumer adds the signed registry and installs from the cache --
trust_key = registry.succeed("cat /tmp/relreg.pub").strip()
client.succeed(
    f"HOME=/tmp USER=relfleet {APM} registry add "
    f"git://registry:9418/relreg --name relreg --tag {RELEASE_TAG} --trust-key {shlex.quote(trust_key)}",
    timeout=120,
)
client.succeed(
    f"HOME=/tmp USER=relfleet {APM} update --registry relreg",
    timeout=120,
)
client.succeed(
    "HOME=/tmp USER=relfleet NIX_REMOTE= "
    f"{APM} install --yes relpkg --registry relreg",
    timeout=240,
)
client.succeed(f"test -x {STORE_PATH}/bin/relpkg")
client.succeed(
    "PROFILE_BIN=/var/lib/profiles/per-user/relfleet/current/bin/relpkg; "
    f"test -x \"$PROFILE_BIN\" && \"$PROFILE_BIN\" | grep -qx 'relpkg {RELPKG_VERSION}'"
)

# The registry's static cache server logged a NAR GET from the client.
journal = registry.succeed("journalctl -u test-static-cache-server.main.service --no-pager")
assert "GET /sysreg-cache/nar/" in journal, journal

# -- 4. Skip path: a second registry release over the same closure -----
second = registry.succeed(textwrap.dedent(f"""
    set -euo pipefail
    exec 2>&1
    export HOME=/var/tmp/apr-release-home
    export PATH={GIT_BIN}:{NIX_BIN}:$PATH
    export NIX_REMOTE=""
    export GIT_AUTHOR_NAME=Test GIT_AUTHOR_EMAIL=test@test
    export GIT_COMMITTER_NAME=Test GIT_COMMITTER_EMAIL=test@test
    export NIX_CONF_DIR=/var/tmp/nix-conf
    {APR} release {SECOND_RELEASE_TAG} \\
      --registry relreg \\
      --key-id release \\
      --channel stable \\
      --count 256 \\
      --cache-url http://registry:8000/sysreg-cache \\
      --upload-url file:///var/lib/test-static-cache-server/sysreg-cache 2>&1
"""), timeout=300)
print("=== second apr release output ===\n" + second)
assert f"Released relreg {SECOND_RELEASE_TAG}" in second, second
assert "Generated static cache: 0 narinfos, 0 NARs" in second, second
assert "remote-skipped" in second, second
