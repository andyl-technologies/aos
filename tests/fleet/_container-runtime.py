import json
import shlex
import textwrap

runtime.wait_for_unit("aos-container-runtime-test.service", timeout=120)
runtime.succeed(f"{CONTAINERD_PKG}/bin/containerd --version")
runtime.succeed(f"{RUNC_PKG}/sbin/runc --version")
runtime.succeed(f"{NERDCTL_PKG}/bin/nerdctl --version")

# Reuse the APM VM fixture's local identity/config conventions. Publishing
# happens in the VM, using only AOS packages already carried by the fleet
# image and the explicit fixture closure.
runtime.succeed(
    textwrap.dedent(f"""\
        set -eu
        {FIXTURES_SETUP_PREAMBLE}
        APR="{APR_PKG}/bin/apr"
        export XDG_CACHE_HOME="$HOME/.cache"
        export XDG_CONFIG_HOME="$HOME/.config"
        export XDG_DATA_HOME="$HOME/.local/share"
        export XDG_STATE_HOME="$HOME/.local/state"

        output=$("$APR" keys generate initial --registry container-runtime-reg 2>&1)
        printf '%s\\n' "$output"
        trust=$(printf '%s\\n' "$output" \\
          | {GREP_PKG}/bin/grep -o 'container-runtime-reg:Ed25519:[A-Za-z0-9+/=]*' \\
          | {COREUTILS_PKG}/bin/head -n1)
        test -n "$trust"
        key="$HOME/.config/apm/keys/container-runtime-reg-initial.key"
        "$APR" add "file://$HOME/.local/share/apm/registries/container-runtime-reg" \\
          --name container-runtime-reg --no-clone --trust-key "$trust"
        "$APR" keys register initial --registry container-runtime-reg --key "$key"
        "$APR" create container-runtime-reg --trust-key "$trust" \\
          --trust-key-id initial --key-id initial
        REG_DIR="$REG_STORAGE/container-runtime-reg"
        cd {PUBLICATION_PROJECT}
        "$APR" publish {FIXTURE_TOOL} \\
          --registry container-runtime-reg \\
          --key-id initial

        mkdir -p /var/lib/aos-container-fixtures
        NIX_CONFIG='experimental-features = nix-command' \\
          "$APR" cache generate \\
          --registry container-runtime-reg \\
          --output /var/lib/aos-container-fixtures/cache \\
          --cache-url http://127.0.0.1:18120 \\
          --priority 45 \\
          --registry-key-id initial
        "$APR" release 1.0.0 \\
          --registry container-runtime-reg \\
          --key-id initial --channel stable --init-channel

        cp -a "$REG_DIR" /var/lib/aos-container-fixtures/registry
        # Signed channel resolution requires the publisher's trust anchor.
        printf '%s\\n' "$trust" > /var/lib/aos-container-fixtures/trust-key
        PYTHONUNBUFFERED=1 {COREUTILS_PKG}/bin/nohup \\
          {PYTHON3_PKG}/bin/python3 -m http.server 18120 \\
          --bind 127.0.0.1 \\
          --directory /var/lib/aos-container-fixtures/cache \\
          > /var/lib/aos-container-fixtures/cache-http.log 2>&1 &
        printf '%s\\n' "$!" > /var/lib/aos-container-fixtures/cache-http.pid
    """),
    timeout=180,
)
runtime.wait_until_succeeds(
    f"{CURL_PKG}/bin/curl --fail --silent http://127.0.0.1:18120/nix-cache-info",
    timeout=30,
)

runtime.succeed(
    f"{NERDCTL} load --input {DOCKER_ARCHIVE}/image.docker.tar",
    timeout=360,
)
images = runtime.succeed(f"{NERDCTL} images --format '{{{{.Repository}}}}:{{{{.Tag}}}}'")
assert "aos:latest" in images.splitlines(), images

# Every command is passed as an OCI argv vector. The init process must exec
# it directly: the chosen workload becomes PID 1 and shell punctuation in
# an ordinary argument remains data.
pid = runtime.succeed(
    f"{NERDCTL} run --rm --net none aos:latest {BASH} -c 'printf \"%s\\n\" \"$$\"'",
    timeout=120,
)
assert pid.strip() == "1", pid

literal = "literal; touch /tmp/aos-container-init-reparsed"
literal_output = runtime.succeed(
    f"{NERDCTL} run --rm --net none aos:latest {COREUTILS_PKG}/bin/printf '%s\\n' "
    + shlex.quote(literal),
    timeout=120,
)
assert literal_output.strip() == literal, literal_output

# Each fresh container initializes its local Nix state before the workload
# starts; the short default command timeout only suits later exec calls.
runtime.succeed(
    f"{NERDCTL} run --rm --net none aos:latest /usr/bin/apm --version",
    timeout=120,
)
runtime.succeed(
    f"{NERDCTL} run --rm --net none aos:latest /usr/bin/apm --help",
    timeout=120,
)
runtime.succeed(
    f"{NERDCTL} run --rm --net none aos:latest {BASH} -c "
    + shlex.quote("test ! -e /usr/bin/aos && test ! -e /usr/bin/apr"),
    timeout=120,
)

mounts = " --volume /var/lib/aos-container-fixtures/registry:/fixtures/registry:ro"
mounts += " --volume /var/lib/aos-container-fixtures/trust-key:/fixtures/trust-key:ro"

# Dockerfile RUN bypasses the image entrypoint. APM must initialize its
# embedded state itself before the first package mutation in that image.
runtime.succeed(
    f"{NERDCTL} run --rm --net host --entrypoint {BASH}"
    + mounts
    + " aos:latest -c "
    + shlex.quote(
        textwrap.dedent(f"""\
            set -eu
            report_failure() {{
              status=$?
              if [ "$status" -ne 0 ]; then
                for log in /tmp/registry-add.log /tmp/install.log /tmp/install.json; do
                  if [ -f "$log" ]; then
                    printf '\\n%s\\n' "$log" >&2
                    cat "$log" >&2
                  fi
                done
              fi
            }}
            trap report_failure EXIT

            /usr/bin/apm registry add --trust-key "$(cat /fixtures/trust-key)" file:///fixtures/registry \\
              --name container-runtime-reg > /tmp/registry-add.log 2>&1
            /usr/bin/apm --json install container-runtime-tool \\
              --registry container-runtime-reg --yes \\
              > /tmp/install.json 2> /tmp/install.log
            test "$({PROFILE_BIN})" = 'container-runtime-tool 1.0.0'
            test -s /var/lib/profiles/per-user/root/current/native-deployment.json
            test -L /var/lib/profiles/per-user/root/current/evaluation.json
            cat /tmp/install.json
        """)
    )
    + " > /tmp/aos-container-entrypoint-bypass.json"
    + " 2> /tmp/aos-container-entrypoint-bypass.log"
    + ' || { status=$?; cat /tmp/aos-container-entrypoint-bypass.log >&2; exit "$status"; }',
    timeout=180,
)
bypass_install = json.loads(
    runtime.succeed(f"{COREUTILS_PKG}/bin/cat /tmp/aos-container-entrypoint-bypass.json")
)
assert bypass_install["status"] == "installed", bypass_install
assert bypass_install["startup_pending"] == [], bypass_install
assert bypass_install["generation"] > 0, bypass_install
assert bypass_install["downloads"]["imported"] > 0, bypass_install

runtime.succeed(
    f"{NERDCTL} run --detach --name aos-runtime-state --net host"
    + mounts
    + f" aos:latest {COREUTILS_PKG}/bin/sleep infinity",
    timeout=120,
)
initial_installed = json.loads(
    runtime.succeed(
        f"{NERDCTL} exec aos-runtime-state /usr/bin/apm --json list --installed",
        timeout=60,
    )
)
assert isinstance(initial_installed, list), initial_installed
system_installed = json.loads(
    runtime.succeed(
        f"{NERDCTL} exec aos-runtime-state /usr/bin/apm --json list --installed --system",
        timeout=60,
    )
)
assert system_installed == initial_installed, system_installed
runtime.succeed(
    f"{NERDCTL} exec aos-runtime-state {BASH} -c "
    + shlex.quote(
        "set -eu; "
        "ready=/nix/var/nix/.aos-container-ready; "
        'test -s "$ready"; '
        f'test "$({COREUTILS_PKG}/bin/wc -l < "$ready")" -eq 2; '
        f"{GREP_PKG}/bin/grep -Fx 'schema=aos.container.ready/v1' \"$ready\"; "
        f"start=$({COREUTILS_PKG}/bin/cut -d ' ' -f 22 /proc/1/stat); "
        f'{GREP_PKG}/bin/grep -Fx "pid1_start_time=$start" "$ready"'
    )
)

# The image owns a local Nix database and no daemon socket. Both direct GC
# and APM GC must retain every root named by the baked inventory.
runtime.wait_until_succeeds(
    f"{NERDCTL} exec aos-runtime-state {BASH} -c "
    + shlex.quote(
        "set -eu; "
        'test "$NIX_REMOTE" = local; '
        "test ! -S /nix/var/nix/daemon-socket/socket; "
        "IFS= read -r root < /usr/lib/aos-container/baked-roots; "
        'test -n "$root"; '
        f'{NIX_STORE} --check-validity "$root"'
    ),
    timeout=60,
)
runtime.succeed(
    f"{NERDCTL} exec aos-runtime-state {BASH} -c "
    + shlex.quote(
        "set -eu; "
        "root_dir=/nix/var/nix/gcroots/aos-container-baked; "
        "inventory=/usr/lib/aos-container/baked-roots; "
        'test -d "$root_dir"; '
        'test ! -L "$root_dir"; '
        f'test "$({FINDUTILS_PKG}/bin/find "$root_dir" -mindepth 1 -maxdepth 1 | '
        f'{COREUTILS_PKG}/bin/wc -l)" -eq "$({COREUTILS_PKG}/bin/wc -l < "$inventory")"; '
        "while IFS= read -r root; do "
        'root_name="${root##*/}"; '
        'test -L "$root_dir/$root_name"; '
        f'test "$({COREUTILS_PKG}/bin/readlink "$root_dir/$root_name")" = "$root"; '
        'done < "$inventory"'
    )
)
for collect in [
    f"{NIX_STORE} --gc",
    "/usr/bin/apm gc",
]:
    runtime.succeed(
        f"{NERDCTL} exec aos-runtime-state {BASH} -c "
        + shlex.quote(
            "set -eu; "
            + collect
            + "; "
            "while IFS= read -r root; do "
            f'{NIX_STORE} --check-validity "$root"; '
            'test -e "$root"; '
            "done < /usr/lib/aos-container/baked-roots"
        ),
        timeout=180,
    )

# A read-only root advertises the init-derived marker. Mutation is rejected
# by APM before config or Nix state access, while help remains executable.
runtime.succeed(
    f"{NERDCTL} run --rm --read-only --net none aos:latest /usr/bin/apm --help",
    timeout=120,
)
runtime.succeed(
    "set -eu; "
    f"if {NERDCTL} run --rm --read-only --net none aos:latest "
    "/usr/bin/apm install container-runtime-tool --yes "
    ">/tmp/aos-container-read-only.out 2>&1; then exit 1; fi; "
    "grep -F 'this AOS container is read-only; package mutations are unavailable' "
    "/tmp/aos-container-read-only.out",
    timeout=120,
)
runtime.succeed(
    f"{NERDCTL} run --detach --name aos-runtime-read-only "
    f"--read-only --net none aos:latest {COREUTILS_PKG}/bin/sleep infinity",
    timeout=120,
)
runtime.succeed(
    "set -eu; "
    f"if {NERDCTL} exec aos-runtime-read-only /usr/bin/apm install "
    "container-runtime-tool --yes "
    ">/tmp/aos-container-read-only-exec.out 2>&1; then exit 1; fi; "
    "grep -F 'this AOS container is read-only; package mutations are unavailable' "
    "/tmp/aos-container-read-only-exec.out"
)
runtime.succeed(f"{NERDCTL} rm --force aos-runtime-read-only")

# The fixture is absent from the image. Drive its local APR/APM registry
# through a real static-cache download, import, execution, restart, and
# removal. The container never sees the VM's Nix database or store path.
runtime.succeed(
    f"{NERDCTL} exec aos-runtime-state /usr/bin/apm registry add "
    '--trust-key "$(cat /var/lib/aos-container-fixtures/trust-key)" '
    "file:///fixtures/registry --name container-runtime-reg"
)
registries = json.loads(
    runtime.succeed(
        f"{NERDCTL} exec aos-runtime-state /usr/bin/apm --json registry list"
    )
)
assert any(
    registry.get("name") == "container-runtime-reg" for registry in registries
), registries
search = json.loads(
    runtime.succeed(
        f"{NERDCTL} exec aos-runtime-state /usr/bin/apm --json search "
        "container-runtime-tool --registry container-runtime-reg"
    )
)
assert any(
    package.get("name") == "container-runtime-tool" for package in search
), search
runtime.fail(
    f"{NERDCTL} exec aos-runtime-state {NIX_STORE} --check-validity {FIXTURE_TOOL}"
)
runtime.succeed(
    f"{NERDCTL} exec aos-runtime-state /usr/bin/apm install --system "
    "container-runtime-tool --registry container-runtime-reg --yes "
    "> /tmp/aos-container-install.out 2>&1",
    timeout=120,
)
runtime.succeed(
    f"{GREP_PKG}/bin/grep -E 'GET /[^ ]+\\.narinfo HTTP/' "
    "/var/lib/aos-container-fixtures/cache-http.log"
)
runtime.succeed(
    f"{GREP_PKG}/bin/grep -E 'GET /nar/[^ ]+\\.nar\\.zst HTTP/' "
    "/var/lib/aos-container-fixtures/cache-http.log"
)
runtime.succeed(
    f"{NERDCTL} exec aos-runtime-state {NIX_STORE} --check-validity {FIXTURE_TOOL}"
)
assert "container-runtime-tool 1.0.0" in runtime.succeed(
    f"{NERDCTL} exec aos-runtime-state {PROFILE_BIN}"
)
runtime.succeed(
    f"{NERDCTL} exec aos-runtime-state {BASH} -c "
    + shlex.quote(
        "test -s /var/lib/profiles/per-user/root/current/native-deployment.json; "
        "test -L /var/lib/profiles/per-user/root/current/evaluation.json"
    )
)

runtime.succeed(f"{NERDCTL} stop --time 10 aos-runtime-state", timeout=60)
runtime.succeed(f"{NERDCTL} start aos-runtime-state", timeout=120)
runtime.wait_until_succeeds(
    f"{NERDCTL} inspect --format '{{{{.State.Status}}}}' aos-runtime-state | grep -Fx running",
    timeout=60,
)
installed = json.loads(
    runtime.succeed(
        f"{NERDCTL} exec aos-runtime-state /usr/bin/apm --json list --installed"
    )
)
assert any(
    package.get("name") == "container-runtime-tool" for package in installed
), installed
assert "container-runtime-tool 1.0.0" in runtime.succeed(
    f"{NERDCTL} exec aos-runtime-state {PROFILE_BIN}"
)

runtime.succeed(
    f"{NERDCTL} exec aos-runtime-state /usr/bin/apm remove "
    "container-runtime-tool --yes",
    timeout=120,
)
runtime.fail(f"{NERDCTL} exec aos-runtime-state {PROFILE_BIN}")
runtime.succeed(f"{NERDCTL} rm --force aos-runtime-state")
