"""Phase 1 of hub-oci: fleet bootstrap, registry/endpoint setup, and container publish."""

import json
import shlex
import textwrap

from helpers import HubOciContext


def run_bootstrap_and_publish(ctx: HubOciContext) -> dict:
    """Bootstraps Hub, configures registries/endpoints, and publishes OCI graphs."""
    hub = ctx.hub
    publisher = ctx.publisher
    consumer = ctx.consumer
    AOS = ctx.AOS
    APR = ctx.APR
    CURL = ctx.CURL
    JQ = ctx.JQ
    MOUNT = ctx.MOUNT
    HUB = ctx.HUB
    OCI = ctx.OCI
    PUBLICATION_INPUTS = ctx.PUBLICATION_INPUTS
    LAYOUT = ctx.LAYOUT
    DELIVERY_LAYOUT = ctx.DELIVERY_LAYOUT
    AOS_PKG = ctx.AOS_PKG
    AOS_VERSION = ctx.AOS_VERSION
    AOS_HUB_PKG = ctx.AOS_HUB_PKG
    COREUTILS_PKG = ctx.COREUTILS_PKG
    CURL_PKG = ctx.CURL_PKG
    GAWK_PKG = ctx.GAWK_PKG
    GIT_PKG = ctx.GIT_PKG
    JQ_PKG = ctx.JQ_PKG
    NIX_PKG = ctx.NIX_PKG
    OPENSSH_PKG = ctx.OPENSSH_PKG
    PUBLICATION_INPUTS_BASENAME = ctx.PUBLICATION_INPUTS_BASENAME
    PROBE_PUBLIC_KEY = ctx.PROBE_PUBLIC_KEY
    SYSTEMD_PKG = ctx.SYSTEMD_PKG
    hub_command = ctx.hub_command
    reviewed = ctx.reviewed
    reviewed_control = ctx.reviewed_control
    browser_session_token = ctx.browser_session_token
    http_status = ctx.http_status

    # The fleet image and generated identity are part of this qualification,
    # not host conveniences. The TLS client must trust only the normal AOS PKI
    # bundle, and all three guests must receive their runtime fleet identity.
    for machine, expected_name in (
        (hub, "hub"),
        (publisher, "publisher"),
        (consumer, "consumer"),
    ):
        assert machine.succeed("cat /etc/hostname").strip() == expected_name
        machine.succeed(f"grep -F ' {expected_name}' /etc/hosts")
        machine.succeed("test -L /etc/resolv.conf && test -s /etc/resolv.conf")
        machine.succeed("grep -q 'BEGIN CERTIFICATE' /etc/ssl/certs/ca-certificates.crt")

    hub.wait_for_unit("aos-hub.service", timeout=120)
    hub.succeed("systemctl restart aos-hub-oci-attestation.service aos-hub-oci-tls.service")
    try:
        hub.wait_for_unit("aos-hub-oci-tls.service", timeout=120)
    except Exception as error:
        diagnostics = hub.succeed(textwrap.dedent("""
            systemctl --no-pager --full status aos-hub-oci-tls.service || true
            journalctl --no-pager -u aos-hub-oci-tls.service -n 100 || true
        """))
        raise AssertionError((error, diagnostics)) from error
    hub.wait_until_succeeds(f"{CURL} -fsS {HUB}/healthz", timeout=120)
    publisher.wait_until_succeeds(f"{CURL} -fsS {OCI}/healthz", timeout=120)
    consumer.succeed(f"{CURL} -fsS {OCI}/healthz")
    consumer.fail(
        f"{CURL_PKG}/bin/curl --cacert /dev/null "
        f"-fsS {OCI}/healthz"
    )

    # Initialize the real packaged service as its service identity with its
    # sole SQLite writer stopped. No seed state or direct database edits exist.
    hub.succeed(textwrap.dedent(f"""
        set -eu
        systemctl stop aos-hub.service
        printf '%s\n' 'fleet-root-password' | \
          {SYSTEMD_PKG}/bin/systemd-run --pipe --wait --collect \
            --uid=aos-hub --gid=aos-hub \
            {AOS_HUB_PKG}/bin/aos-hub --root /var/lib/aos-hub init \
              --root-email fleet-root@example.test --root-password-stdin
        install -d -o aos-hub -g aos-hub -m 0750 \
          /var/lib/aos-hub/storage/public \
          /var/lib/aos-hub/storage/private
        systemctl start aos-hub.service aos-hub-oci-tls.service
    """), timeout=180)
    hub.wait_until_succeeds(f"{CURL} -fsS {HUB}/healthz", timeout=120)

    token = browser_session_token()

    # The publisher alone sees the host-built production artifact. Consumers
    # can acquire it only through the Hub Distribution route.
    publisher.succeed(textwrap.dedent(f"""
        set -eu
        mkdir -p /run/aos-host-store
        {MOUNT} -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,ro \
          aos-host-store /run/aos-host-store
        test -f {LAYOUT}/oci-layout
        test -f {LAYOUT}/index.json
        test -d {LAYOUT}/blobs/sha256
        test -f {PUBLICATION_INPUTS}/oci-layout/oci-layout
        test -f {PUBLICATION_INPUTS}/image.oci.tar
        test -f {PUBLICATION_INPUTS}/evidence-layout/oci-layout
        test -f {PUBLICATION_INPUTS}/evidence.oci.tar
        test -f {PUBLICATION_INPUTS}/signature-input.json
        test -f {PUBLICATION_INPUTS}/signing-request.json
        test -f {PUBLICATION_INPUTS}/publication-roots.json
        test -f {PUBLICATION_INPUTS}/EXTERNAL-SIGNING-REQUIRED
    """), timeout=120)
    consumer.fail(f"test -e /nix/store/{PUBLICATION_INPUTS_BASENAME}")

    # Generate real APR signing identities before the registries establish
    # their trust roots. These test keys also drive the external container
    # finalizer once the production publication-input bundle is available.
    public_trust = publisher.succeed(textwrap.dedent(f"""
        set -eu
        export HOME=/var/lib/aos-oci-publisher USER=publisher
        mkdir -p "$HOME"
        output=$({APR} keys generate initial --registry containers 2>&1)
        printf '%s\n' "$output" >&2
        printf '%s\n' "$output" | {GAWK_PKG}/bin/awk '/Public key:/ {{print $NF; exit}}'
    """), timeout=120).strip()
    private_trust = publisher.succeed(textwrap.dedent(f"""
        set -eu
        export HOME=/var/lib/aos-oci-publisher USER=publisher
        output=$({APR} keys generate initial --registry containers-private 2>&1)
        printf '%s\n' "$output" >&2
        printf '%s\n' "$output" | {GAWK_PKG}/bin/awk '/Public key:/ {{print $NF; exit}}'
    """), timeout=120).strip()
    assert public_trust.startswith("containers:Ed25519:"), public_trust
    assert private_trust.startswith("containers-private:Ed25519:"), private_trust

    # Production Nix stops at private-key-free publication inputs. A
    # qualification-only external key signs the exact emitted PAE at runtime;
    # AOS then verifies that SSHSIG and atomically assembles the final bundle.
    finalized = json.loads(publisher.succeed(textwrap.dedent(f"""
        set -euo pipefail
        export HOME=/var/lib/aos-oci-publisher USER=publisher
        export PATH={GIT_PKG}/bin:{OPENSSH_PKG}/bin:$PATH
        mkdir -p "$HOME"
        key="$HOME/.config/apm/keys/containers-initial.key"
        test -f "$key"
        rm -rf /var/tmp/container-final /var/tmp/container-publication-surface
        rm -f /var/tmp/container-signature.pae /var/tmp/container-signature.pae.sig
        {AOS} --json --progress off --color never container prepare-signature \
          {PUBLICATION_INPUTS} --output /var/tmp/container-signature.pae
        {OPENSSH_PKG}/bin/ssh-keygen -Y sign -f "$key" \
          -n aos-container-signature-dsse-v1 \
          /var/tmp/container-signature.pae
        {AOS} --json --progress off --color never container finalize-signature \
          {PUBLICATION_INPUTS} \
          --signer {shlex.quote(public_trust)} \
          --signature /var/tmp/container-signature.pae.sig \
          --output /var/tmp/container-final
    """), timeout=900).splitlines()[-1])
    assert finalized["verification"] == "verified-external-sshsig", finalized
    signed_release = finalized["release_identity"]
    signed_root = finalized["index_digest"]
    assert signed_root.startswith("sha256:"), finalized
    signed_root_hex = signed_root.removeprefix("sha256:")
    publisher.succeed(textwrap.dedent(f"""
        set -eu
        {COREUTILS_PKG}/bin/rm -rf {DELIVERY_LAYOUT}
        {COREUTILS_PKG}/bin/cp -a {LAYOUT} {DELIVERY_LAYOUT}
        test -f {DELIVERY_LAYOUT}/blobs/sha256/{signed_root_hex}
        {COREUTILS_PKG}/bin/cp \
          {DELIVERY_LAYOUT}/blobs/sha256/{signed_root_hex} \
          {DELIVERY_LAYOUT}/index.json
    """), timeout=120)
    publisher.fail(
        f"{AOS} --json --progress off --color never container finalize-signature "
        f"{PUBLICATION_INPUTS} --signer {shlex.quote(public_trust)} "
        "--signature /var/tmp/container-signature.pae.sig "
        "--output /var/tmp/container-final"
    )

    # The verified container sidecar crosses the ordinary signed APR release
    # and managed Hub publication boundary before the OCI tag is committed.
    # Prepare the authoring registry now; its release is staged once the Hub
    # registry and its acknowledged OCI route exist.
    publisher.succeed(textwrap.dedent(f"""
        set -euo pipefail
        export HOME=/var/lib/aos-oci-publisher USER=publisher
        export PATH={GIT_PKG}/bin:{NIX_PKG}/bin:$PATH
        export NIX_REMOTE=""
        export NIX_CONF_DIR="$HOME/.config/nix"
        mkdir -p "$NIX_CONF_DIR"
        printf '%s\n' \
          'experimental-features = nix-command' \
          'sandbox = false' \
          'build-users-group =' \
          > "$NIX_CONF_DIR/nix.conf"
        git config --global user.name 'OCI Qualification Publisher'
        git config --global user.email 'oci-publisher@example.test'
        key="$HOME/.config/apm/keys/containers-initial.key"
        package_version=$({JQ_PKG}/bin/jq -er \
          .identity.packageVersion \
          /var/tmp/container-final/container-release.json)
        test "$package_version" = "{AOS_VERSION}"
        {APR} add "file://$HOME/.local/share/apm/registries/containers" \
          --name containers --no-clone --trust-key {shlex.quote(public_trust)}
        {APR} keys register initial --registry containers --key "$key"
        {APR} create containers --trust-key {shlex.quote(public_trust)} \
          --trust-key-id initial --key-id initial
    """), timeout=900)

    reviewed(
        publisher,
        "oci-org-create",
        "org create",
        "--slug acme --display-name 'Acme OCI qualification'",
        token,
    )
    org = json.loads(
        publisher.succeed(hub_command("org show acme", token))
    )["data"]["organization"]
    org_scope = org["stable_id"]
    reviewed(
        publisher,
        "oci-public-network-grant",
        "network-policy grant",
        f"instance:public --consumer-scope {shlex.quote(org_scope)}",
        token,
    )
    reviewed(
        publisher,
        "oci-instance-binding-grant",
        "binding grant",
        f"instance:default --consumer-scope {shlex.quote(org_scope)}",
        token,
    )
    reviewed(
        publisher,
        "oci-public-domain-create",
        "domain add",
        "hub --org acme",
        token,
    )

    reviewed_control(
        publisher,
        "oci-controller-account",
        "org service-account create plan acme oci-controller",
        "org service-account create apply",
        token,
    )
    reviewed_control(
        publisher,
        "oci-controller-membership",
        "org member set-role plan --principal-kind service_account "
        f"--principal acme/oci-controller --scope {shlex.quote(org_scope)} "
        "--role owner --if-version absent",
        "org member set-role apply",
        token,
    )
    controller_token_response = reviewed_control(
        publisher,
        "oci-controller-token",
        f"access-token issue plan {shlex.quote(org_scope)} "
        "--owner service_account:acme/oci-controller "
        "--permission endpoint.read --permission endpoint.manage "
        "--permission network_policy.manage "
        "--ttl-secs 3600 --comment 'OCI topology controller'",
        "access-token issue apply",
        token,
    )
    controller_secret = controller_token_response["data"]["result"]["secret"]
    controller_grant = json.loads(publisher.succeed(
        f"{CURL} -fsS -X POST "
        "-H 'Content-Type: application/x-www-form-urlencoded' "
        f"-H 'Authorization: Bearer {controller_secret}' "
        "--data-urlencode "
        "'grant_type=urn:aos:params:oauth:grant-type:provisioning-token' "
        f"{HUB}/oauth2/token"
    ))
    controller_token = controller_grant["access_token"]

    client_token_response = reviewed_control(
        publisher,
        "oci-client-token",
        f"access-token issue plan {shlex.quote(org_scope)} "
        "--owner service_account:acme/oci-controller "
        "--permission read --permission publish --ttl-secs 3600 "
        "--comment 'OCI standard client'",
        "access-token issue apply",
        token,
    )
    client_secret = client_token_response["data"]["result"]["secret"]
    assert client_secret.startswith("aos_"), client_token_response

    def prepare_registry(slug, visibility, prefix, trust):
        reviewed(
            publisher,
            f"{slug}-registry-create",
            "registry create",
            f"--org acme --name {slug} --visibility {visibility} "
            f"--trust-key {shlex.quote(trust)}",
            token,
        )
        reviewed(
            publisher,
            f"{slug}-placement-create",
            "placement add",
            f"registry:acme/{slug} primary --binding instance-default "
            f"--prefix {prefix} --kind complete --desired-state active --read enabled",
            token,
        )
        placement = json.loads(publisher.succeed(
            hub_command(f"placement show registry:acme/{slug} primary", token)
        ))["data"]["placement"]
        reviewed(
            publisher,
            f"{slug}-placement-scan",
            "placement scan",
            f"registry:acme/{slug} primary "
            f"--if-version {shlex.quote(placement['resource_version'])}",
            token,
            apply_args="--wait --timeout 2m",
            timeout=240,
        )
        placement = json.loads(publisher.succeed(
            hub_command(f"placement show registry:acme/{slug} primary", token)
        ))["data"]["placement"]
        reviewed(
            publisher,
            f"{slug}-placement-promote",
            "placement promote",
            f"registry:acme/{slug} primary "
            f"--if-version {shlex.quote(placement['resource_version'])}",
            token,
        )

    prepare_registry("containers", "public", "public", public_trust)
    prepare_registry("containers-private", "private", "private", private_trust)

    # A registry placement also carries the binary cache that the signed APR
    # release publishes beside the OCI blobs. Seed deterministic non-OCI keys
    # that sort on both sides of `oci/blobs/sha256/` before any inventory can
    # begin, so every provider inventory generation of this placement must
    # enumerate the blob namespace alone rather than page through them. The
    # service writes staged NARs beside these keys later, so the seeded
    # directories must belong to it.
    PUBLIC_PLACEMENT_ROOT = "/var/lib/aos-hub/storage/public"
    # `nix-cache-info` is a prepared publication pointer that release
    # finalization compares against the placement, so it is never seeded.
    SEEDED_NON_OCI_KEYS = [
        "0000000000000000000000000000000a.narinfo",
        "nar/0000000000000000000000000000000a.nar.zst",
        "nar/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz.nar.zst",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz.narinfo",
    ]
    hub.succeed(textwrap.dedent(f"""
        set -eu
        for key in {" ".join(shlex.quote(key) for key in SEEDED_NON_OCI_KEYS)}; do
            install -d -o aos-hub -g aos-hub -m 0750 \
              "$(dirname {PUBLIC_PLACEMENT_ROOT}/$key)"
            printf 'seeded non-OCI placement key %s\n' "$key" | \
              install -o aos-hub -g aos-hub -m 0644 /dev/stdin \
                {PUBLIC_PLACEMENT_ROOT}/$key
        done
    """))
    inventory_seeded_at = int(hub.succeed("date +%s").strip())

    # A registry with no delivery route on any host is still browsable on the
    # control authority. Its page and the instance home both say that this
    # host does not deliver it; machine clients and absent slugs still 404.
    unrouted_trust = publisher.succeed(textwrap.dedent(f"""
        set -eu
        export HOME=/var/lib/aos-oci-publisher USER=publisher
        output=$({APR} keys generate initial --registry unrouted 2>&1)
        printf '%s\n' "$output" >&2
        printf '%s\n' "$output" | {GAWK_PKG}/bin/awk '/Public key:/ {{print $NF; exit}}'
    """), timeout=120).strip()
    assert unrouted_trust.startswith("unrouted:Ed25519:"), unrouted_trust
    reviewed(
        publisher,
        "unrouted-registry-create",
        "registry create",
        "--org acme --name unrouted --visibility public "
        f"--trust-key {shlex.quote(unrouted_trust)}",
        token,
    )
    unrouted_page = consumer.succeed(f"{CURL} -fsS {HUB}/acme/unrouted/")
    assert "no public route on this host yet" in unrouted_page, unrouted_page
    assert unrouted_trust in unrouted_page, unrouted_page
    instance_home = consumer.succeed(f"{CURL} -fsS {HUB}/")
    unrouted_row = next(
        row for row in instance_home.split("<tr")
        if 'href="/acme/unrouted/"' in row
    )
    assert "no route on this host" in unrouted_row, unrouted_row
    assert http_status(consumer, f"{HUB}/acme/unrouted/-/packages") == "200"
    assert http_status(consumer, f"{HUB}/acme/unrouted/", "application/json") == "404"
    assert http_status(consumer, f"{HUB}/acme/absent/") == "404"

    def report_endpoint(stable_id, tls_observed):
        last_error = None
        for _ in range(5):
            endpoint = json.loads(publisher.succeed(
                hub_command(f"endpoint show {stable_id}", token)
            ))["data"]["endpoint"]
            generation = int(endpoint["desired_generation"])
            observation = {
                "stableId": stable_id,
                "expectedObservationVersion": endpoint["resource_version"],
                "controllerLeaseId": f"fleet-oci-controller-{stable_id}",
                "controllerGeneration": 1,
                "observation": {
                    "observedGeneration": generation,
                    "boundaryRevision": endpoint["desired"]["boundary_revision"],
                    "state": "healthy",
                    "listenerObserved": True,
                    "tlsObserved": tls_observed,
                },
            }
            status, stdout, stderr = publisher.execute(
                f"{CURL} -sS -w '\\n%{{http_code}}' -X POST "
                "-H 'Content-Type: application/json' "
                "-H 'Connect-Protocol-Version: 1' "
                f"-H 'Authorization: Bearer {controller_token}' "
                f"--data {shlex.quote(json.dumps(observation))} "
                f"{HUB}/aos.hub.v1.DeliveryControllerService/ReportEndpoint"
            )
            body_text = stdout.decode("utf-8", errors="replace")
            lines = body_text.rsplit("\n", 1)
            http_code = lines[-1].strip() if lines else ""
            if status == 0 and http_code == "200":
                return generation
            last_error = (status, http_code, body_text, stderr.decode("utf-8", errors="replace"))
        raise AssertionError(f"ReportEndpoint failed for {stable_id}: {last_error}")

    reviewed(
        publisher,
        "oci-private-network-create",
        "network-policy add",
        "oci-private-network --stable-id oci-private-network "
        "--kind source-allowlist --org acme "
        "--allowlist-id fleet-oci-private-v1 "
        "--protected-transport required --probe-location fleet-oci",
        token,
    )
    private_net_rev = json.loads(publisher.succeed(
        hub_command("network-policy revision show oci-private-network@1", token)
    ))["data"]["revision"]
    private_net_obs = {
        "boundaryId": "oci-private-network",
        "revision": 1,
        "expectedObservationVersion": private_net_rev["lifecycle"]["resource_version"],
        "controllerLeaseId": "fleet-oci-controller-oci-private-network",
        "controllerGeneration": 1,
        "observation": {
            "state": "verified",
            "protectedTransportObserved": True,
            "trustedIngressObserved": "none",
        },
    }
    status, stdout, stderr = publisher.execute(
        f"{CURL} -sS -w '\\n%{{http_code}}' -X POST "
        "-H 'Content-Type: application/json' "
        "-H 'Connect-Protocol-Version: 1' "
        f"-H 'Authorization: Bearer {controller_token}' "
        f"--data {shlex.quote(json.dumps(private_net_obs))} "
        f"{HUB}/aos.hub.v1.NetworkPolicyControllerService/ReportNetworkPolicyRevision"
    )
    body_text = stdout.decode("utf-8", errors="replace")
    http_code = body_text.rsplit("\n", 1)[-1].strip()
    assert status == 0 and http_code == "200", (status, http_code, body_text, stderr)
    private_net_rev = json.loads(publisher.succeed(
        hub_command("network-policy revision show oci-private-network@1", token)
    ))["data"]["revision"]
    reviewed(
        publisher,
        "oci-private-network-activate",
        "network-policy revision activate",
        "oci-private-network@1 --mode overlap --default-for-new-plans yes "
        f"--if-version {shlex.quote(private_net_rev['lifecycle']['resource_version'])}",
        token,
    )

    endpoints = [
        ("oci-public", "https://hub:8443", "hub-oci-public", "instance:public@1"),
        ("oci-private", "https://192.168.50.11:8443", "hub-oci-private", "oci-private-network@1"),
    ]
    endpoint_generations = {}
    for stable_id, origin, certificate_ref, network_policy in endpoints:
        reviewed(
            publisher,
            f"{stable_id}-endpoint-create",
            "endpoint add",
            f"{origin} --stable-id {stable_id} --org acme "
            f"--network-policy {network_policy} --ingress layer7 "
            "--listener-provider layer7 --listener-resource-id aos-hub-oci-tls.service "
            f"--tls-provider external --certificate-ref {certificate_ref} "
            "--probe-provider native-file --probe-signer-secret-ref fleet-probe-v1 "
            f"--probe-public-key {PROBE_PUBLIC_KEY}",
            token,
        )
        publisher.succeed(f"{CURL} -fsS {origin}/healthz")
        endpoint_generations[stable_id] = report_endpoint(stable_id, True)

    for slug, stable_id, access in (
        ("containers", "oci-public", "public"),
        ("containers-private", "oci-private", "hub-auth"),
    ):
        generation = endpoint_generations[stable_id]
        route_id = f"{stable_id}-route"
        reviewed(
            publisher,
            f"{route_id}-create",
            "route add",
            f"registry:acme/{slug} --stable-id {route_id} "
            f"--endpoint {stable_id}@{generation} --base-path "
            + shlex.quote("")
            + " "
            + f"--mode hub-proxy --placement primary --serves oci --access {access}",
            token,
        )
        routes = json.loads(publisher.succeed(
            hub_command(f"route list registry:acme/{slug}", token)
        ))["data"]["routes"]
        route = next(item for item in routes if item["stable_id"] == route_id)
        if slug == "containers":
            # `route add` creates the registry's only route disabled.
            disabled_page = consumer.succeed(f"{CURL} -fsS {HUB}/acme/containers/")
            assert "delivery route is disabled" in disabled_page, disabled_page
        reviewed(
            publisher,
            f"{route_id}-enable",
            "route enable",
            f"{route_id} --if-version {shlex.quote(route['resource_version'])}",
            token,
        )
        publisher.wait_until_succeeds(
            hub_command(f"route list registry:acme/{slug}", token)
            + f" | {JQ} -e '.data.routes[] | select(.stable_id == \"{route_id}\") "
            "| .observation.state == \"healthy\"'",
            timeout=180,
        )

    push = json.loads(publisher.succeed(
        f"HOME=/var/lib/aos-oci-publisher {AOS} "
        f"--json --progress off --color never container push {DELIVERY_LAYOUT} "
        "hub:8443/aos:latest --hub https://hub:8443 "
        f"--token {shlex.quote(token)}",
        timeout=900,
    ))
    root_digest = push["index_digest"]
    manifest_digest = push["manifest_digest"]
    assert root_digest.startswith("sha256:"), push
    assert manifest_digest.startswith("sha256:"), push
    shared_push = json.loads(publisher.succeed(
        f"HOME=/var/lib/aos-oci-publisher {AOS} "
        f"--json --progress off --color never container push {DELIVERY_LAYOUT} "
        "hub:8443/shared:latest --mount-from aos --hub https://hub:8443 "
        f"--token {shlex.quote(token)}",
        timeout=900,
    ))
    assert shared_push["index_digest"] == root_digest, shared_push

    private_push = json.loads(publisher.succeed(
        f"HOME=/var/lib/aos-oci-publisher {AOS} "
        f"--json --progress off --color never container push {DELIVERY_LAYOUT} "
        "192.168.50.11:8443/aos:private --hub https://192.168.50.11:8443 "
        f"--token {shlex.quote(token)}",
        timeout=900,
    ))
    assert private_push["index_digest"] == root_digest, private_push
    assert signed_root == root_digest, (signed_root, root_digest)

    # The signed release crosses the staged registry lifecycle. A new Hub
    # origin first receives the signed registry initialization and its default
    # HEAD; APR then stages the release from a maintainer branch, uploading its
    # cache, catalog objects, and exact signed OCI graph while withholding the
    # release and channel pointers until finalization.
    REGISTRY_DIR = "/var/lib/aos-oci-publisher/.local/share/apm/registries/containers"
    AUTHORING_BRANCH = "qualification/aos-container"
    STAGE_ID = "aos-container"
    STAGE_RECORD = "/var/tmp/container-registry-stage.json"
    STAGE_UPLOAD_URL = "http://hub:8420/acme/containers"

    def publisher_apr(script, timeout=900):
        environment = textwrap.dedent(f"""
            set -euo pipefail
            export HOME=/var/lib/aos-oci-publisher USER=publisher
            export PATH={GIT_PKG}/bin:{NIX_PKG}/bin:$PATH
            export NIX_REMOTE=""
            export NIX_CONF_DIR="$HOME/.config/nix"
        """)
        return publisher.succeed(
            environment + textwrap.dedent(script),
            timeout=timeout,
        )

    def stage_record(path):
        publisher_apr(f"""
            {APR} --json stage show {STAGE_ID} --registry containers > {path}
        """)
        return json.loads(publisher.succeed(f"cat {path}"))

    # Browser session JWTs expire after five minutes. Release staging may spend
    # longer generating its cache, so APR authenticates as an org publisher
    # whose provisioning token exchanges for a one-hour access token.
    token = browser_session_token()
    release_token_response = reviewed_control(
        publisher,
        "oci-release-token",
        f"access-token issue plan {shlex.quote(org_scope)} "
        "--owner service_account:acme/oci-controller "
        "--permission read --permission publish --ttl-secs 3600 "
        "--comment 'OCI release publisher'",
        "access-token issue apply",
        token,
    )
    release_secret = release_token_response["data"]["result"]["secret"]
    release_bearer = json.loads(publisher.succeed(
        f"{CURL} -fsS -X POST "
        "-H 'Content-Type: application/x-www-form-urlencoded' "
        f"-H 'Authorization: Bearer {release_secret}' "
        "--data-urlencode "
        "'grant_type=urn:aos:params:oauth:grant-type:provisioning-token' "
        f"{HUB}/oauth2/token"
    ))["access_token"]

    # Staging reads the destination's public HEAD and ref advertisement at the
    # upload URL and calls the stage API on the same origin. Serve the
    # registry's Git surface and binary cache from the Hub control origin.
    reviewed(
        publisher,
        "control-endpoint-create",
        "endpoint add",
        "http://hub:8420 --stable-id fleet-native-hub --org acme "
        "--acknowledge-cleartext --network-policy instance:public@1 --ingress hub "
        "--listener-provider hub-native --listener-resource-id aos-hub.service "
        "--probe-provider native-file --probe-signer-secret-ref fleet-probe-v1 "
        f"--probe-public-key {PROBE_PUBLIC_KEY}",
        token,
    )
    control_generation = report_endpoint("fleet-native-hub", False)
    reviewed(
        publisher,
        "containers-git-route-create",
        "route add",
        "registry:acme/containers --stable-id containers-git-route "
        f"--endpoint fleet-native-hub@{control_generation} "
        "--base-path /acme/containers --mode hub-proxy --placement primary "
        "--serves git --serves cache --access public",
        token,
    )
    git_route = next(
        item
        for item in json.loads(publisher.succeed(
            hub_command("route list registry:acme/containers", token)
        ))["data"]["routes"]
        if item["stable_id"] == "containers-git-route"
    )
    reviewed(
        publisher,
        "containers-git-route-enable",
        "route enable",
        "containers-git-route "
        f"--if-version {shlex.quote(git_route['resource_version'])}",
        token,
    )
    publisher.wait_until_succeeds(
        hub_command("route list registry:acme/containers", token)
        + f" | {JQ} -e '.data.routes[] | select(.stable_id == \"containers-git-route\") "
        "| .observation.state == \"healthy\"'",
        timeout=180,
    )

    publisher_apr(f"""
        rm -rf /var/tmp/container-bootstrap-surface
        {APR} origin upload --registry containers \
          --upload-url file:///var/tmp/container-bootstrap-surface
    """)
    bootstrap = json.loads(publisher.succeed(
        hub_command(
            "registry publish upload acme/containers",
            release_bearer,
            "--root /var/tmp/container-bootstrap-surface",
        ),
        timeout=900,
    ))["data"]
    assert bootstrap["state"] == "ready", bootstrap

    publisher_apr(f"""
        git -C {REGISTRY_DIR} switch -c {AUTHORING_BRANCH}
        package_version=$({JQ_PKG}/bin/jq -er \
          .identity.packageVersion \
          /var/tmp/container-final/container-release.json)
        {APR} release {shlex.quote(signed_release)} --registry containers \
          --stage {STAGE_ID} \
          --container-release /var/tmp/container-final/container-release.json \
          --container-signature-input /var/tmp/container-final/signature-input.json \
          --container-layout /var/tmp/container-final/layout \
          --store-path {AOS_PKG} --name aos --version "$package_version" \
          --description 'AOS production command-line tools' \
          --license Apache-2.0 --maintainer 'Andyl, Inc.' \
          --key-id initial \
          --cache-url {STAGE_UPLOAD_URL}/ \
          --upload-url {STAGE_UPLOAD_URL} \
          --token {shlex.quote(release_bearer)}
    """)
    registry_stage = stage_record(STAGE_RECORD)
    stage_revision = registry_stage["revision"]
    assert registry_stage["state"] == "ready", registry_stage
    assert stage_revision["registry"] == "acme/containers", stage_revision
    assert stage_revision["revision"] == 1, stage_revision
    assert stage_revision["release_id"] == signed_release, stage_revision
    assert stage_revision["source_branch"] == AUTHORING_BRANCH, stage_revision
    assert stage_revision["container"]["repository"] == "aos", stage_revision
    assert stage_revision["container"]["release"]["oci"]["index"]["digest"] == signed_root
    # The candidate is not a release yet: its immutable version tag is absent.
    publisher.fail(hub_command(
        f"registry container tag show acme/containers aos {shlex.quote(signed_release)}",
        token,
    ))

    def signed_publish(token, mutation):
        return (
            f"HOME=/var/lib/aos-oci-publisher {AOS} "
            "--json --progress off --color never container publish aos "
            "hub:8443/aos:stable "
            "--release /var/tmp/container-final/container-release.json "
            "--release-layout /var/tmp/container-final/layout "
            "--signature-input /var/tmp/container-final/signature-input.json "
            "--registry acme/containers "
            "--registry-origin https://hub:8443 "
            f"--registry-token {shlex.quote(token)} "
            f"--hub {HUB} --token {shlex.quote(token)} "
            + mutation
        )

    token = browser_session_token()
    staged = json.loads(publisher.succeed(
        signed_publish(
            token,
            f"--stage-only --registry-stage {STAGE_RECORD} "
            "--idempotency-key hub-oci-signed-stage",
        ),
        timeout=900,
    ))
    assert staged["state"] == "staged", staged
    assert staged["index_digest"] == signed_root, staged
    assert staged["tag_updated"] is False, staged
    assert staged["verification"] == "pending-control-plane-commit", staged
    assert staged["registry_stage"]["revision"] == stage_revision, staged
    assert staged["registry_stage"]["state"] == "ready", staged
    assert staged["missing_paths"] == [], staged

    # Finalization publishes the frozen release and binds its immutable OCI
    # version tag. The channel is initialized separately and its pointers are
    # uploaded from the default channel branch.
    publisher_apr(f"""
        {APR} release {shlex.quote(signed_release)} --registry containers \
          --from-stage {STAGE_ID} --stage-revision 1 \
          --upload-url {STAGE_UPLOAD_URL} \
          --token {shlex.quote(release_bearer)}
    """)
    released_stage = stage_record("/var/tmp/container-registry-stage-released.json")
    assert released_stage["state"] == "released", released_stage
    assert released_stage["released_version"] == signed_release, released_stage
    assert released_stage["revision"] == stage_revision, released_stage
    version_tag_command = hub_command(
        f"registry container tag show acme/containers aos {shlex.quote(signed_release)}",
        token,
    )
    publisher.wait_until_succeeds(version_tag_command, timeout=180)
    version_tag = json.loads(publisher.succeed(version_tag_command))["data"]["tag"]
    assert version_tag["digest"] == signed_root, version_tag

    publisher_apr(f"""
        {APR} channel init stable {shlex.quote(signed_release)} \
          --registry containers --key-id initial
        git -C {REGISTRY_DIR} switch stable
        rm -rf /var/tmp/container-channel-surface
        {APR} origin upload --registry containers \
          --upload-url file:///var/tmp/container-channel-surface
        {APR} verify --registry containers
        git -C {REGISTRY_DIR} switch {AUTHORING_BRANCH}
    """)
    indexed = json.loads(publisher.succeed(
        hub_command(
            "registry publish upload acme/containers",
            release_bearer,
            "--root /var/tmp/container-channel-surface",
        ),
        timeout=900,
    ))["data"]
    assert indexed["state"] == "ready", indexed
    token = browser_session_token()
    try:
        publisher.wait_until_succeeds(
            hub_command(
                f"registry container provenance show acme/containers aos {signed_root} "
                f"--release {shlex.quote(signed_release)}",
                token,
            ),
            timeout=180,
        )
    except Exception as error:
        diagnostics = hub.succeed(textwrap.dedent("""
            systemctl --no-pager --full status aos-hub.service || true
            journalctl --no-pager -u aos-hub.service -n 200 || true
        """))
        raise AssertionError((error, diagnostics)) from error
    verified_publish = json.loads(publisher.succeed(
        signed_publish(token, "--idempotency-key hub-oci-signed-commit"),
        timeout=900,
    ))
    assert verified_publish["verification"] == "verified", verified_publish
    assert verified_publish["index_digest"] == signed_root, verified_publish
    assert verified_publish["target_tag"] == "stable", verified_publish
    assert verified_publish["source_kind"] == "channel", verified_publish
    publication_id = verified_publish["publication_id"]
    assert publication_id, verified_publish

    # Build a second platform manifest through the public Distribution API.
    # Its config declares arm64 and its layers are the exact production AOS
    # layers; the qualification pulls but never executes this synthetic graph.
    # The independently flake-qualified cross output owns runnable arm64 bytes.
    multi_push_token = json.loads(publisher.succeed(
        f"{CURL} -fsS -H "
        + shlex.quote(f"Authorization: Bearer {token}")
        + " "
        + shlex.quote(
            f"{OCI}/v2/token?service=hub:8443&scope=repository:aos:pull,push"
        )
    ))["token"]
    multi_root = publisher.succeed(textwrap.dedent(f"""
        set -euo pipefail
        work=/var/tmp/aos-multi-platform
        rm -rf "$work"
        mkdir -p "$work"
        cp {LAYOUT}/index.json "$work/layout-index.json"
        production_index_digest=$(jq -er \
          '.manifests | select(length == 1) | .[0].digest' \
          "$work/layout-index.json")
        production_index_blob={LAYOUT}/blobs/sha256/$(printf '%s' \
          "$production_index_digest" | cut -d: -f2)
        test -f "$production_index_blob"
        cp "$production_index_blob" "$work/production-index.json"
        amd64_manifest=$(jq -er \
          '.manifests[] | select(.platform.os == "linux" and .platform.architecture == "amd64") | .digest' \
          "$work/production-index.json")
        amd64_blob={LAYOUT}/blobs/sha256/$(printf '%s' "$amd64_manifest" | cut -d: -f2)
        cp "$amd64_blob" "$work/amd64-manifest.json"
        config_digest=$(jq -er .config.digest "$work/amd64-manifest.json")
        config_blob={LAYOUT}/blobs/sha256/$(printf '%s' "$config_digest" | cut -d: -f2)
        jq -cS '.architecture = "arm64"' "$config_blob" > "$work/arm64-config.json"
        arm64_config_digest=sha256:$(sha256sum "$work/arm64-config.json" | cut -d' ' -f1)
        arm64_config_size=$(wc -c < "$work/arm64-config.json")
        jq -cS \
          --arg digest "$arm64_config_digest" \
          --argjson size "$arm64_config_size" \
          '.config.digest = $digest | .config.size = $size' \
          "$work/amd64-manifest.json" > "$work/arm64-manifest.json"
        arm64_manifest_digest=sha256:$(sha256sum "$work/arm64-manifest.json" | cut -d' ' -f1)
        arm64_manifest_size=$(wc -c < "$work/arm64-manifest.json")
        jq -cS \
          --arg digest "$arm64_manifest_digest" \
          --argjson size "$arm64_manifest_size" \
          '.manifests += [(.manifests[] | select(.platform.os == "linux" and .platform.architecture == "amd64") | .digest = $digest | .size = $size | .platform.architecture = "arm64")]' \
          "$work/production-index.json" > "$work/multi-index.json"
        multi_digest=sha256:$(sha256sum "$work/multi-index.json" | cut -d' ' -f1)

        upload_blob() {{
          file=$1
          digest=$2
          headers="$work/upload.headers"
          {CURL} -fsS -D "$headers" -o /dev/null -X POST \
            -H 'Content-Length: 0' \
            -H 'Authorization: Bearer {multi_push_token}' \
            {OCI}/v2/aos/blobs/uploads/
          location=$(sed -n 's/^location: *//ip' "$headers" | tr -d '\r' | tail -n1)
          test -n "$location"
          case "$location" in http*) ;; *) location={OCI}$location ;; esac
          {CURL} -fsS -o /dev/null -X PATCH \
            -H 'Content-Type: application/octet-stream' \
            -H 'Authorization: Bearer {multi_push_token}' \
            --data-binary @"$file" "$location"
          case "$location" in *\\?*) separator='&' ;; *) separator='?' ;; esac
          {CURL} -fsS -o /dev/null -X PUT \
            -H 'Content-Length: 0' \
            -H 'Authorization: Bearer {multi_push_token}' \
            "$location$separator"digest="$digest"
        }}

        upload_blob "$work/arm64-config.json" "$arm64_config_digest"
        {CURL} -fsS -o /dev/null -X PUT \
          -H 'Content-Type: application/vnd.oci.image.manifest.v1+json' \
          -H 'Authorization: Bearer {multi_push_token}' \
          --data-binary @"$work/arm64-manifest.json" \
          {OCI}/v2/aos/manifests/$arm64_manifest_digest
        {CURL} -fsS -o /dev/null -X PUT \
          -H 'Content-Type: application/vnd.oci.image.index.v1+json' \
          -H 'Authorization: Bearer {multi_push_token}' \
          --data-binary @"$work/multi-index.json" \
          {OCI}/v2/aos/manifests/multi
        printf '%s\n' "$multi_digest"
    """), timeout=900).strip()
    assert multi_root.startswith("sha256:"), multi_root


    return {
        "PUBLIC_PLACEMENT_ROOT": PUBLIC_PLACEMENT_ROOT,
        "SEEDED_NON_OCI_KEYS": SEEDED_NON_OCI_KEYS,
        "client_secret": client_secret,
        "endpoint_generations": endpoint_generations,
        "inventory_seeded_at": inventory_seeded_at,
        "manifest_digest": manifest_digest,
        "multi_root": multi_root,
        "publication_id": publication_id,
        "root_digest": root_digest,
        "signed_release": signed_release,
        "signed_root": signed_root,
        "token": token,
    }
