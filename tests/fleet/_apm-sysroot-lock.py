# Fleet test script extracted from tests/fleet/apm-sysroot-lock.nix.
# Embedded via builtins.readFile after tool and store path exports.

import shlex
import textwrap

target.wait_for_unit("multi-user.target", timeout=300)
target.wait_until_succeeds(
    "systemctl is-active --quiet aos-image-boot-commit.service",
    timeout=420,
)

# Expose only this host-built fixture closure at canonical store paths.
# The image itself stays immutable and no package is rebuilt in-guest.
target.succeed(textwrap.dedent(f"""
    set -eu
    mkdir -p /run/aos-host-store
    {MOUNT} -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,ro \
      aos-host-store /run/aos-host-store
    closure=/run/aos-host-store/$(basename {CLOSURE_INFO})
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
        else
          echo "unsupported fixture store object: $source_path" >&2
          exit 1
        fi
      fi
    done < "$closure/store-paths"
    {NIX_STORE} --load-db < "$closure/registration"
    # Prune transitive `.drv` input refs so static cache generation
    # exports the published fixtures and their direct derivations without
    # compressing compiler-bootstrap source trees inside the VM.
    {SQLITE3} /nix/var/nix/db/db.sqlite \\
      "DELETE FROM Refs WHERE referrer IN (SELECT id FROM ValidPaths WHERE path LIKE '%.drv');"
    {NIX_STORE} --check-validity {DIVERGENT_APP}
    {NIX_STORE} --check-validity {COMPATIBLE_APP}
"""), timeout=180)

# An organization publishes the running sysroot graph separately from
# the application graph, preserving both versions of shared packages.
target.succeed(textwrap.dedent(f"""
    set -eu
    export HOME=/var/lib/apm-lock-author USER=publisher
    export PATH={GIT_BIN}:{NIX_BIN}:$PATH
    export NIX_REMOTE=""
    export NIX_CONFIG='experimental-features = nix-command'
    mkdir -p "$HOME"
    {GIT} config --global user.name 'Platform Publisher'
    {GIT} config --global user.email platform@example.test
    image_state=/var/lib/profiles/image/state.json
    running_top=$(readlink -f /usr/lib/aos/toplevel)
    package=$({JQ} -er \
      '. as $state | .generations[] | select(.number == $state.running) | .package_name' \
      "$image_state")
    version=$({JQ} -er '. as $state | .generations[] | select(.number == $state.running) | .version' "$image_state")

    # Every published graph carries provenance tied to its registry signer.
    mkdir -p "$HOME/.config/apm/registries.d"
    for registry in lock-system lock-apps; do
      {APR} keys generate release --registry "$registry" > "$HOME/keygen.out" 2>&1
      public_key=$({AWK} '/Public key:/ {{print $NF; exit}}' "$HOME/keygen.out")
      printf '%s\\n' "$public_key" > "$HOME/$registry.pub"
      key="$HOME/.config/apm/keys/$registry-release.key"
      {APR} create "$registry" --trust-key "$public_key" \\
        --trust-key-id release --key "$key"
      printf '[registry]\\nname = "%s"\\nurl = "file://%s/.local/share/apm/registries/%s"\\n\\n[registry.signing_keys]\\nrelease = "%s"\\n' \\
        "$registry" "$HOME" "$registry" "$key" \\
        > "$HOME/.config/apm/registries.d/$registry.toml"
    done

    {APR} publish "$running_top" --registry lock-system --key-id release \\
      --name "$package" --version "$version" --sysroot \\
      --description 'Authenticated running AOS image' --license MIT \\
      --maintainer platform@example.test
    (cd {SYSTEM_PUBLICATION} && {APR} publish {SSL_V1} --registry lock-system --key-id release)
    (cd {SYSTEM_PUBLICATION} && {APR} publish {COMPRESSION_V1} --registry lock-system --key-id release)
    mkdir -p "$HOME/lock-apps-cache"
    {APR} release 1.0.0 --registry lock-system --key-id release \\
      --channel stable --init-channel

    (cd {APPS_PUBLICATION} && {APR} publish {SSL_V2} --registry lock-apps --key-id release)
    (cd {APPS_PUBLICATION} && {APR} publish {COMPRESSION_V2} --registry lock-apps --key-id release)
    (cd {APPS_PUBLICATION} && {APR} publish {DIVERGENT_APP} --registry lock-apps --key-id release)
    (cd {APPS_PUBLICATION} && {APR} publish {COMPATIBLE_APP} --registry lock-apps --key-id release)
    {APR} release 1.0.0 --registry lock-apps --key-id release \\
      --channel stable --init-channel \\
      --cache-url "file://$HOME/lock-apps-cache" \\
      --upload-url "file://$HOME/lock-apps-cache"
"""), timeout=300)

target.succeed(textwrap.dedent(f"""
    set -eu
    export HOME=/var/lib/apm-lock-consumer USER=operator
    mkdir -p "$HOME"
    {APM} registry add \\
      file:///var/lib/apm-lock-author/.local/share/apm/registries/lock-system \\
      --name lock-system \\
      --trust-key "$(cat /var/lib/apm-lock-author/lock-system.pub)"
    {APM} registry add \\
      file:///var/lib/apm-lock-author/.local/share/apm/registries/lock-apps \\
      --name lock-apps \\
      --trust-key "$(cat /var/lib/apm-lock-author/lock-apps.pub)"
"""), timeout=120)


def apm(command):
    return (
        "HOME=/var/lib/apm-lock-consumer USER=operator "
        + APM
        + " "
        + command
    )


blocked = target.fail(apm("install lock-app --dry-run --yes 2>&1"))
assert "sysroot-lock violation" in blocked, blocked
assert "lock-ssl" in blocked and "lock-compression" in blocked, blocked

partial = target.fail(
    apm(
        "install lock-app --dry-run --yes "
        "--ignore-sysroot-lock=lock-ssl 2>&1"
    )
)
assert "lock-compression" in partial, partial

target.succeed(
    apm(
        "install lock-app --dry-run --yes "
        "--ignore-sysroot-lock=lock-ssl,lock-compression"
    )
)
target.succeed(
    apm("install lock-app --dry-run --yes --ignore-sysroot-lock")
)
target.succeed(apm("install lock-compatible --dry-run --yes"))

# Install through the explicit exception and prove query porcelain still
# reports the divergence from the authenticated running image.
target.succeed(
    apm(
        "install lock-app --yes "
        "--ignore-sysroot-lock=lock-ssl,lock-compression"
    ),
    timeout=180,
)
shown = target.succeed(apm("show lock-app 2>&1"))
assert "Sysroot-lock violations" in shown, shown
assert "lock-ssl" in shown and "lock-compression" in shown, shown
listed = target.succeed(apm("list 2>&1"))
assert "lock-app/lock-apps 2.0.0" in listed, listed
assert "sysroot-locked" in listed, listed
target.succeed(apm("remove lock-app --yes"))

target.succeed("test -L /usr/lib/aos/toplevel")
target.succeed("test -s /var/lib/profiles/image/state.json")
