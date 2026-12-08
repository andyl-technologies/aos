"""Phase 2 of hub-oci: OCI distribution discovery, pulls, and container runtime lifecycle."""

import json
import shlex
import textwrap

from helpers import HubOciContext


def run_distribution_and_runtime(ctx: HubOciContext, state: dict) -> dict:
    """Verifies anonymous/private OCI distribution, daemonless pull, and containerd runtime."""
    publisher = ctx.publisher
    consumer = ctx.consumer
    AOS = ctx.AOS
    CURL = ctx.CURL
    HUB = ctx.HUB
    OCI = ctx.OCI
    NERDCTL = ctx.NERDCTL
    APR_PKG = ctx.APR_PKG
    CONTAINERD_PKG = ctx.CONTAINERD_PKG
    COREUTILS_PKG = ctx.COREUTILS_PKG
    FIXTURES_SETUP_PREAMBLE = ctx.FIXTURES_SETUP_PREAMBLE
    FIXTURE_TOOL = ctx.FIXTURE_TOOL
    FIXTURE_TOOL_CLOSURE_INFO = ctx.FIXTURE_TOOL_CLOSURE_INFO
    FIXTURE_TOOL_PROJECT = ctx.FIXTURE_TOOL_PROJECT
    GIT_PKG = ctx.GIT_PKG
    GREP_PKG = ctx.GREP_PKG
    NERDCTL_PKG = ctx.NERDCTL_PKG
    NIX_PKG = ctx.NIX_PKG
    PYTHON3_PKG = ctx.PYTHON3_PKG
    RUNC_PKG = ctx.RUNC_PKG
    SQLITE_PKG = ctx.SQLITE_PKG
    UTIL_LINUX_PKG = ctx.UTIL_LINUX_PKG
    hub_command = ctx.hub_command
    reviewed = ctx.reviewed
    repository_token = ctx.repository_token

    client_secret = state["client_secret"]
    manifest_digest = state["manifest_digest"]
    multi_root = state["multi_root"]
    publication_id = state["publication_id"]
    root_digest = state["root_digest"]
    signed_release = state["signed_release"]
    signed_root = state["signed_root"]
    token = state["token"]

    public_pull_token = repository_token(
        consumer, OCI, "hub:8443", "aos", "pull"
    )
    # Anonymous human discovery and anonymous machine delivery must describe
    # and consume the same exact public OCI graph. These requests carry no Hub
    # session cookie, bearer, or registry credential.
    public_containers = consumer.succeed(
        f"{CURL} -fsS {HUB}/acme/containers/-/containers/repositories"
    )
    assert 'aria-current="page">Containers' in public_containers, public_containers
    assert 'repository=aos' in public_containers, public_containers
    assert 'hub:8443/aos' in public_containers, public_containers
    public_repository = consumer.succeed(
        f"{CURL} -fsS '{HUB}/acme/containers/-/containers/repository?repository=aos'"
    )
    assert 'Container repository aos' in public_repository, public_repository
    assert 'tag=latest' in public_repository, public_repository
    assert 'docker pull hub:8443/aos' in public_repository, public_repository
    public_tag = consumer.succeed(
        f"{CURL} -fsS '{HUB}/acme/containers/-/containers/tag?repository=aos&tag=latest'"
    )
    assert 'aos:latest' in public_tag, public_tag
    assert root_digest in public_tag, public_tag
    assert 'linux/amd64' in public_tag, public_tag
    public_manifest = consumer.succeed(
        f"{CURL} -fsS '{HUB}/acme/containers/-/containers/manifest?repository=aos&digest={root_digest}'"
    )
    assert root_digest in public_manifest, public_manifest
    assert 'Runnable platforms' in public_manifest, public_manifest
    assert 'linux/amd64' in public_manifest, public_manifest
    multi_index = json.loads(consumer.succeed(
        f"{CURL} -fsS "
        "-H 'Accept: application/vnd.oci.image.index.v1+json' "
        f"-H 'Authorization: Bearer {public_pull_token}' "
        f"{OCI}/v2/aos/manifests/multi"
    ))
    multi_platforms = {
        (item["platform"]["os"], item["platform"]["architecture"])
        for item in multi_index["manifests"]
    }
    assert multi_platforms == {("linux", "amd64"), ("linux", "arm64")}, multi_index
    manifest_headers = consumer.succeed(
        f"{CURL} -fsS -D - -o /var/tmp/aos-index.json "
        "-H 'Accept: application/vnd.oci.image.index.v1+json' "
        f"-H 'Authorization: Bearer {public_pull_token}' "
        f"{OCI}/v2/aos/manifests/latest"
    )
    assert "200" in manifest_headers.splitlines()[0], manifest_headers
    fetched_index_sha256 = consumer.succeed(
        f"{COREUTILS_PKG}/bin/sha256sum /var/tmp/aos-index.json"
    ).split()[0]
    assert root_digest == f"sha256:{fetched_index_sha256}", root_digest

    index = json.loads(consumer.succeed("cat /var/tmp/aos-index.json"))
    amd64_descriptor = next(
        descriptor
        for descriptor in index["manifests"]
        if descriptor.get("platform", {}).get("architecture") == "amd64"
    )
    amd64_digest = amd64_descriptor["digest"]
    consumer.succeed(
        f"{CURL} -fsS -o /var/tmp/aos-manifest.json "
        "-H 'Accept: application/vnd.oci.image.manifest.v1+json' "
        f"-H 'Authorization: Bearer {public_pull_token}' "
        f"{OCI}/v2/aos/manifests/{amd64_digest}"
    )
    image_manifest = json.loads(consumer.succeed("cat /var/tmp/aos-manifest.json"))
    first_layer = image_manifest["layers"][0]["digest"]
    range_headers = consumer.succeed(
        f"{CURL} -fsS -D - -o /var/tmp/aos-layer-prefix "
        "-H 'Range: bytes=0-63' "
        f"-H 'Authorization: Bearer {public_pull_token}' "
        f"{OCI}/v2/aos/blobs/{first_layer}"
    )
    assert "206" in range_headers.splitlines()[0], range_headers
    assert "content-range: bytes 0-63/" in range_headers.lower(), range_headers
    consumer.succeed("test $(wc -c < /var/tmp/aos-layer-prefix) -eq 64")
    # ORAS compatibility is exercised at its standard Distribution/referrers
    # protocol boundary; the repository deliberately ships no ORAS binary.
    referrers = json.loads(consumer.succeed(
        f"{CURL} -fsS "
        "-H 'Accept: application/vnd.oci.image.index.v1+json' "
        f"-H 'Authorization: Bearer {public_pull_token}' "
        f"{OCI}/v2/aos/referrers/{signed_root}"
    ))
    assert referrers["manifests"], referrers

    # A wrong digest never aliases valid bytes. A resumable upload survives
    # client disconnect between PATCH requests, reports its durable offset,
    # and rejects a final digest that does not match the accumulated bytes.
    push_token = repository_token(
        consumer, OCI, "hub:8443", "resume", "pull,push", client_secret
    )
    consumer.succeed(textwrap.dedent(f"""
        set -euo pipefail
        headers=/var/tmp/resume-start.headers
        {CURL} -fsS -D "$headers" -o /dev/null -X POST \
          -H 'Content-Length: 0' \
          -H 'Authorization: Bearer {push_token}' \
          {OCI}/v2/resume/blobs/uploads/
        location=$(sed -n 's/^location: *//ip' "$headers" | tr -d '\r' | tail -n1)
        test -n "$location"
        case "$location" in http*) ;; *) location={OCI}$location ;; esac
        printf first > /var/tmp/resume-first
        {CURL} -fsS -o /dev/null -X PATCH \
          -H 'Content-Type: application/octet-stream' \
          -H 'Authorization: Bearer {push_token}' \
          --data-binary @/var/tmp/resume-first "$location"
        {CURL} -fsS -D /var/tmp/resume-status.headers -o /dev/null \
          -H 'Authorization: Bearer {push_token}' "$location"
        grep -Eiq '^range: *(bytes=)?0-4\r?$' /var/tmp/resume-status.headers
        printf second > /var/tmp/resume-second
        {CURL} -fsS -o /dev/null -X PATCH \
          -H 'Content-Type: application/octet-stream' \
          -H 'Authorization: Bearer {push_token}' \
          --data-binary @/var/tmp/resume-second "$location"
        wrong=sha256:0000000000000000000000000000000000000000000000000000000000000000
        if {CURL} -fsS -o /var/tmp/resume-wrong.out -X PUT \
          -H 'Content-Length: 0' \
          -H 'Authorization: Bearer {push_token}' \
          "$location&digest=$wrong"; then
          exit 1
        fi
        {CURL} -fsS -o /dev/null -X DELETE \
          -H 'Authorization: Bearer {push_token}' "$location"
    """))

    consumer.succeed(
        f"{AOS} --json --progress off --color never container pull "
        "hub:8443/aos:latest --hub https://hub:8443 "
        "--platform linux/amd64 --format oci-layout "
        "--output /var/tmp/aos-public-tag",
        timeout=900,
    )
    consumer.succeed(
        f"{AOS} --json --progress off --color never container pull "
        f"hub:8443/aos@{root_digest} --hub https://hub:8443 "
        "--platform linux/amd64 --format oci-layout "
        "--output /var/tmp/aos-public-digest",
        timeout=900,
    )
    consumer.succeed(
        f"{AOS} --json --progress off --color never container pull "
        "hub:8443/aos:stable --hub https://hub:8443 "
        "--platform linux/amd64 --format oci-layout "
        "--output /var/tmp/aos-signed-stable",
        timeout=900,
    )
    for architecture in ("amd64", "arm64"):
        consumer.succeed(
            f"{AOS} --json --progress off --color never container pull "
            "hub:8443/aos:multi --hub https://hub:8443 "
            f"--platform linux/{architecture} --format oci-layout "
            f"--output /var/tmp/aos-multi-{architecture}",
            timeout=900,
        )
    consumer.fail(
        f"{AOS} --json --progress off --color never container pull "
        "hub:8443/aos@sha256:0000000000000000000000000000000000000000000000000000000000000000 "
        "--hub https://hub:8443 --output /var/tmp/aos-wrong-digest"
    )
    consumer.fail(
        f"{AOS} --json --progress off --color never container pull "
        "192.168.50.11:8443/aos:private --hub https://192.168.50.11:8443 "
        "--output /var/tmp/aos-private-anonymous"
    )
    client_grant = json.loads(consumer.succeed(
        f"{CURL} -fsS -X POST "
        "-H 'Content-Type: application/x-www-form-urlencoded' "
        f"-H 'Authorization: Bearer {client_secret}' "
        "--data-urlencode "
        "'grant_type=urn:aos:params:oauth:grant-type:provisioning-token' "
        f"{HUB}/oauth2/token"
    ))
    client_bearer = client_grant["access_token"]
    consumer.succeed(
        f"{AOS} --json --progress off --color never container pull "
        "192.168.50.11:8443/aos:private --hub https://192.168.50.11:8443 "
        f"--token {shlex.quote(client_bearer)} --output /var/tmp/aos-private",
        timeout=900,
    )
    consumer.succeed(
        f"{AOS} --json --progress off --color never container pull "
        f"192.168.50.11:8443/aos@{root_digest} "
        "--hub https://192.168.50.11:8443 "
        f"--token {shlex.quote(client_bearer)} "
        "--output /var/tmp/aos-private-digest",
        timeout=900,
    )

    # Positive read/admin porcelain. The graph is a real production image;
    # repository and tag mutations use the reviewed plan/apply contract.
    repositories = json.loads(publisher.succeed(
        hub_command("registry container repository list acme/containers", token)
    ))["data"]["repositories"]
    assert any(item["repository"] == "aos" for item in repositories), repositories
    repository = json.loads(publisher.succeed(
        hub_command("registry container repository show acme/containers aos", token)
    ))["data"]["repository"]
    assert repository["distribution_reference"] == "hub:8443/aos", repository
    reviewed(
        publisher,
        "aos-repository-description",
        "registry container repository update",
        "acme/containers aos "
        "--description 'Production AOS base image' "
        f"--if-version {shlex.quote(repository['resource_version'])}",
        token,
    )
    reviewed(
        publisher,
        "empty-repository-create",
        "registry container repository create",
        "acme/containers empty "
        "--description 'Delete lifecycle fixture'",
        token,
    )
    empty_repository = json.loads(publisher.succeed(hub_command(
        "registry container repository show acme/containers empty", token
    )))["data"]["repository"]
    reviewed(
        publisher,
        "empty-repository-update",
        "registry container repository update",
        "acme/containers empty "
        "--clear-description "
        f"--if-version {shlex.quote(empty_repository['resource_version'])}",
        token,
    )
    empty_repository = json.loads(publisher.succeed(hub_command(
        "registry container repository show acme/containers empty", token
    )))["data"]["repository"]
    reviewed(
        publisher,
        "empty-repository-delete",
        "registry container repository delete",
        "acme/containers empty "
        f"--if-version {shlex.quote(empty_repository['resource_version'])}",
        token,
    )

    tags = json.loads(publisher.succeed(hub_command(
        "registry container tag list acme/containers aos", token
    )))["data"]["tags"]
    latest = next(item for item in tags if item["tag"] == "latest")
    assert latest["digest"] == root_digest, latest
    publisher.succeed(hub_command(
        "registry container tag show acme/containers aos latest", token
    ))
    publisher.succeed(hub_command(
        "registry container tag resolve acme/containers aos latest", token
    ))
    publisher.succeed(hub_command(
        "registry container tag history acme/containers aos latest", token
    ))
    stable = json.loads(publisher.succeed(hub_command(
        "registry container tag show acme/containers aos stable", token
    )))["data"]["tag"]
    assert stable["digest"] == signed_root, stable
    publisher.fail(hub_command(
        "registry container tag set plan acme/containers aos stable "
        f"--digest {signed_root} --if-version {stable['resource_version']} "
        "--idempotency-key signed-tag-set-denied",
        token,
    ))
    publisher.fail(hub_command(
        "registry container tag unset plan acme/containers aos stable "
        f"--if-digest {signed_root} --if-version {stable['resource_version']} "
        "--idempotency-key signed-tag-unset-denied",
        token,
    ))
    reviewed(
        publisher,
        "candidate-tag-set",
        "registry container tag set",
        "acme/containers aos candidate "
        f"--digest {root_digest}",
        token,
    )
    candidate = json.loads(publisher.succeed(hub_command(
        "registry container tag show acme/containers aos candidate", token
    )))["data"]["tag"]
    reviewed(
        publisher,
        "candidate-tag-unset",
        "registry container tag unset",
        "acme/containers aos candidate "
        f"--if-digest {root_digest} "
        f"--if-version {shlex.quote(candidate['resource_version'])}",
        token,
    )

    publisher.succeed(hub_command(
        "registry container manifest show acme/containers aos latest", token
    ))
    platforms = json.loads(publisher.succeed(hub_command(
        f"registry container platform list acme/containers aos {root_digest}", token
    )))["data"]["platforms"]
    assert any(item["architecture"] == "amd64" for item in platforms), platforms
    platform = json.loads(publisher.succeed(hub_command(
        f"registry container platform show acme/containers aos {root_digest} linux/amd64",
        token,
    )))["data"]["platform"]
    assert platform["manifest_digest"] == manifest_digest, platform
    multi_hub_platforms = json.loads(publisher.succeed(hub_command(
        f"registry container platform list acme/containers aos {multi_root}", token
    )))["data"]["platforms"]
    assert {item["architecture"] for item in multi_hub_platforms} == {"amd64", "arm64"}, multi_hub_platforms
    arm64_platform = json.loads(publisher.succeed(hub_command(
        f"registry container platform show acme/containers aos {multi_root} linux/arm64",
        token,
    )))["data"]["platform"]
    assert arm64_platform["architecture"] == "arm64", arm64_platform
    layers = json.loads(publisher.succeed(hub_command(
        f"registry container layer list acme/containers aos {root_digest} "
        "--platform linux/amd64",
        token,
    )))["data"]["layers"]
    assert layers, layers
    assert any(int(item["shared_repository_count"]) >= 2 for item in layers), layers
    layer = layers[0]
    publisher.succeed(hub_command(
        f"registry container layer show acme/containers aos {root_digest} "
        f"{manifest_digest} {layer['digest']}",
        token,
    ))
    signed_referrers = json.loads(publisher.succeed(hub_command(
        f"registry container referrer list acme/containers aos {signed_root}", token
    )))["data"]["referrers"]
    assert signed_referrers, signed_referrers
    publications = json.loads(publisher.succeed(hub_command(
        "registry container publication list acme/containers --repository aos", token
    )))["data"]["publications"]
    assert any(item["publication_id"] == publication_id for item in publications), publications
    publisher.succeed(hub_command(
        f"registry container publication show acme/containers {publication_id}", token
    ))
    publisher.succeed(hub_command(
        f"registry container provenance show acme/containers aos {signed_root} "
        f"--release {shlex.quote(signed_release)}",
        token,
    ))
    publisher.fail(hub_command(
        "registry container publication show acme/containers missing-publication", token
    ))
    publisher.fail(hub_command(
        f"registry container provenance show acme/containers aos {root_digest} "
        "--release unverified-manual-push",
        token,
    ))

    consumer.wait_for_unit("aos-container-runtime-test.service", timeout=120)
    consumer.succeed(f"{CONTAINERD_PKG}/bin/containerd --version")
    consumer.succeed(f"{RUNC_PKG}/sbin/runc --version")
    consumer.succeed(
        f"{COREUTILS_PKG}/bin/mkdir -p /var/lib/aos-containerd/nerdctl-config"
    )
    consumer.succeed(f"{NERDCTL_PKG}/bin/nerdctl --version")
    consumer.succeed(
        f"printf '%s\\n' {shlex.quote(client_secret)} | "
        f"{NERDCTL} login --username qualification --password-stdin "
        "192.168.50.11:8443"
    )
    print("Pulling public and authenticated OCI references", flush=True)
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 hub:8443/aos:latest",
        timeout=900,
    )
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 hub:8443/aos:stable",
        timeout=900,
    )
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 hub:8443/aos:multi",
        timeout=900,
    )
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/arm64 hub:8443/aos:multi",
        timeout=900,
    )
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 hub:8443/aos@{root_digest}",
        timeout=900,
    )
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 192.168.50.11:8443/aos:private",
        timeout=900,
    )
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 "
        f"192.168.50.11:8443/aos@{root_digest}",
        timeout=900,
    )

    # Seed one real APR/static-cache package outside the image. The pulled AOS
    # container must initialize a daemonless local Nix database, download it,
    # retain it across restart, execute it, and remove it.
    consumer.succeed(textwrap.dedent(rf"""
        set -eu
        {FIXTURES_SETUP_PREAMBLE}
        mkdir -p /run/aos-host-store
        if ! {UTIL_LINUX_PKG}/bin/mountpoint -q /run/aos-host-store; then
          {UTIL_LINUX_PKG}/bin/mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,ro \
            aos-host-store /run/aos-host-store
        fi
        closure=/run/aos-host-store/$(basename {FIXTURE_TOOL_CLOSURE_INFO})
        test -r "$closure/registration"
        while IFS= read -r store_path; do
          if test ! -e "$store_path"; then
            source_path="/run/aos-host-store/$(basename "$store_path")"
            if test -L "$source_path"; then
              ln -s "$(readlink "$source_path")" "$store_path"
            elif test -d "$source_path"; then
              mkdir "$store_path"
              {UTIL_LINUX_PKG}/bin/mount --bind "$source_path" "$store_path"
            elif test -f "$source_path"; then
              touch "$store_path"
              {UTIL_LINUX_PKG}/bin/mount --bind "$source_path" "$store_path"
            fi
          fi
        done < "$closure/store-paths"
        {NIX_PKG}/bin/nix-store --load-db < "$closure/registration"
        # Prune transitive `.drv` input refs so static cache generation
        # exports the published fixture and its direct derivation without
        # compressing compiler-bootstrap source trees inside the VM.
        {SQLITE_PKG}/bin/sqlite3 /nix/var/nix/db/db.sqlite \
          "DELETE FROM Refs WHERE referrer IN (SELECT id FROM ValidPaths WHERE path LIKE '%.drv');"
        APR="{APR_PKG}/bin/apr"
        export XDG_CACHE_HOME="$HOME/.cache"
        export XDG_CONFIG_HOME="$HOME/.config"
        export XDG_DATA_HOME="$HOME/.local/share"
        export XDG_STATE_HOME="$HOME/.local/state"
        key="$HOME/.config/apm/keys/hub-oci-runtime-initial.key"
        output=$("$APR" keys generate initial --registry hub-oci-runtime 2>&1)
        printf '%s\n' "$output"
        trust=$(printf '%s\n' "$output" \
          | {GREP_PKG}/bin/grep -o 'hub-oci-runtime:Ed25519:[A-Za-z0-9+/=]*' \
          | {COREUTILS_PKG}/bin/head -n1)
        test -n "$trust"
        "$APR" add "file://$REG_STORAGE/hub-oci-runtime" \
          --name hub-oci-runtime --no-clone --trust-key "$trust"
        "$APR" keys register initial --registry hub-oci-runtime --key "$key"
        "$APR" create hub-oci-runtime --trust-key "$trust" \
          --trust-key-id initial --key-id initial
        REG_DIR="$REG_STORAGE/hub-oci-runtime"
        (
          cd {FIXTURE_TOOL_PROJECT}
          PATH="{NIX_PKG}/bin:$PATH" \
            "$APR" publish {FIXTURE_TOOL} \
            --registry hub-oci-runtime \
            --key-id initial
        )
        mkdir -p /var/lib/hub-oci-container-fixtures
        printf '%s\n' "$trust" > /var/lib/hub-oci-container-fixtures/trust-key
        NIX_CONFIG='experimental-features = nix-command' \
          "$APR" cache generate \
          --registry hub-oci-runtime \
          --output /var/lib/hub-oci-container-fixtures/cache \
          --cache-url http://127.0.0.1:18120 \
          --priority 45 \
          --no-commit
        {GIT_PKG}/bin/git -C "$REG_DIR" add -A
        {GIT_PKG}/bin/git -C "$REG_DIR" commit \
          -m 'release: hub-oci-container-tool 1.0.0'
        # Consumers resolve packages through the released default channel,
        # not through unreleased commits on its branch.
        "$APR" release 1.0.0 --registry hub-oci-runtime --key-id initial \
          --channel stable --init-channel
        cp -a "$REG_DIR" /var/lib/hub-oci-container-fixtures/registry
        PYTHONUNBUFFERED=1 {COREUTILS_PKG}/bin/nohup \
          {PYTHON3_PKG}/bin/python3 -m http.server 18120 \
          --bind 127.0.0.1 \
          --directory /var/lib/hub-oci-container-fixtures/cache \
          > /var/lib/hub-oci-container-fixtures/cache-http.log 2>&1 &
    """), timeout=240)
    consumer.wait_until_succeeds(
        f"{CURL} -fsS http://127.0.0.1:18120/nix-cache-info",
        timeout=60,
    )

    # Without the operator-provided AOS PKI bundle the private qualification
    # CA is rejected. Mounting that normal input makes the same AOS CLI call
    # succeed from inside the scratch image.
    print("Checking rejection without the operator PKI bundle", flush=True)
    runtime_trust_key = consumer.succeed(
        "cat /var/lib/hub-oci-container-fixtures/trust-key"
    ).strip()
    consumer.fail(
        f"{NERDCTL} run --rm --net host --add-host hub:192.168.50.11 "
        "hub:8443/aos:stable /bin/bash -c "
        + shlex.quote(
            f"/usr/bin/apm registry add --trust-key '{runtime_trust_key}' "
            "https://hub:8443/acme/containers --name hub-oci-runtime "
            "&& /usr/bin/apm update --registry hub-oci-runtime"
        ),
        timeout=180,
    )
    print("Checking the initialized container and package lifecycle", flush=True)
    mounts = (
        " --volume /var/lib/hub-oci-container-fixtures/registry:/fixtures/registry:ro"
        " --volume /etc/ssl/certs/ca-certificates.crt:"
        "/etc/ssl/certs/ca-certificates.crt:ro"
    )
    consumer.succeed(
        f"{NERDCTL} run --detach --name aos-hub-runtime --hostname aos-qualified "
        "--net host --add-host hub:192.168.50.11"
        + mounts
        + " hub:8443/aos:stable sleep infinity",
        timeout=180,
    )
    consumer.wait_until_succeeds(
        f"{NERDCTL} inspect --format '{{{{.State.Status}}}}' aos-hub-runtime "
        "| grep -Fx running",
        timeout=120,
    )
    # Containerd reports the task as running while the image entrypoint is
    # still importing its daemonless Nix registration. Wait for the init-owned
    # marker before asserting the initialized runtime contract.
    consumer.wait_until_succeeds(
        f"{NERDCTL} exec aos-hub-runtime /bin/bash -c "
        + shlex.quote("test -s /nix/var/nix/.aos-container-ready"),
        timeout=180,
    )
    runtime_checks = (
        'test "$(cat /etc/hostname)" = aos-qualified',
        "grep -Eq '(^|[[:space:]])hub([[:space:]]|$)' /etc/hosts",
        "test -s /etc/resolv.conf",
        "grep -q MIIDHzCCAgeg /etc/ssl/certs/ca-certificates.crt",
        "grep -q MIIDHzCCAgeg /etc/ssl/certs/ca-bundle.crt",
        "grep -q MIIDHzCCAgeg /etc/pki/tls/certs/ca-bundle.crt",
        'test "$NIX_REMOTE" = local',
        "test ! -S /nix/var/nix/daemon-socket/socket",
        "test ! -e /usr/bin/aos",
        "test ! -e /usr/bin/apr",
    )
    for check in runtime_checks:
        consumer.succeed(
            f"{NERDCTL} exec aos-hub-runtime /bin/bash -c "
            + shlex.quote(check)
        )
    consumer.succeed(
        f"{NERDCTL} exec aos-hub-runtime /usr/bin/apm --json list --installed"
    )
    # Default-channel selection verifies signed channel partitions, so the
    # consumer pins the fixture registry's signing key instead of skipping
    # verification.
    runtime_trust_key = consumer.succeed(
        "cat /var/lib/hub-oci-container-fixtures/trust-key"
    ).strip()
    consumer.succeed(
        f"{NERDCTL} exec aos-hub-runtime /usr/bin/apm registry add "
        f"--trust-key '{runtime_trust_key}' file:///fixtures/registry "
        "--name hub-oci-runtime"
    )
    consumer.succeed(
        f"{NERDCTL} exec aos-hub-runtime /usr/bin/apm install "
        "hub-oci-container-tool --registry hub-oci-runtime --yes",
        timeout=180,
    )
    consumer.succeed(
        f"{NERDCTL} exec aos-hub-runtime "
        "/var/lib/profiles/per-user/root/current/bin/hub-oci-container-tool"
    )
    consumer.succeed(f"{NERDCTL} stop --time 10 aos-hub-runtime", timeout=60)
    consumer.succeed(f"{NERDCTL} start aos-hub-runtime", timeout=180)
    consumer.succeed(
        f"{NERDCTL} exec aos-hub-runtime "
        "/var/lib/profiles/per-user/root/current/bin/hub-oci-container-tool"
    )
    consumer.succeed(
        f"{NERDCTL} exec aos-hub-runtime /usr/bin/apm remove "
        "hub-oci-container-tool --yes",
        timeout=180,
    )
    consumer.fail(
        f"{NERDCTL} exec aos-hub-runtime "
        "/var/lib/profiles/per-user/root/current/bin/hub-oci-container-tool"
    )
    consumer.succeed(f"{NERDCTL} rm --force aos-hub-runtime")


    state["client_bearer"] = client_bearer
    return state
