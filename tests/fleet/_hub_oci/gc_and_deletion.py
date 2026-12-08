"""Phase 3 of hub-oci: retention, GC, inventory verification, routes, and deletion."""

import json
import shlex
import textwrap

from helpers import HubOciContext


def run_gc_and_deletion(ctx: HubOciContext, state: dict) -> None:
    """Verifies retention, GC plans/fences, inventory ticks, instance routes, and deletion."""
    hub = ctx.hub
    publisher = ctx.publisher
    consumer = ctx.consumer
    AOS = ctx.AOS
    CURL = ctx.CURL
    DELIVERY_LAYOUT = ctx.DELIVERY_LAYOUT
    HUB = ctx.HUB
    JQ = ctx.JQ
    NERDCTL = ctx.NERDCTL
    OCI = ctx.OCI
    PRIVATE_OCI = ctx.PRIVATE_OCI
    SQLITE_PKG = ctx.SQLITE_PKG
    hub_command = ctx.hub_command
    reviewed = ctx.reviewed
    browser_session_token = ctx.browser_session_token

    PUBLIC_PLACEMENT_ROOT = state["PUBLIC_PLACEMENT_ROOT"]
    SEEDED_NON_OCI_KEYS = state["SEEDED_NON_OCI_KEYS"]
    client_bearer = state["client_bearer"]
    endpoint_generations = state["endpoint_generations"]
    inventory_seeded_at = state["inventory_seeded_at"]
    root_digest = state["root_digest"]
    signed_root = state["signed_root"]

    # Pulls and container initialization can outlive the short-lived session
    # JWT. Authenticate again before reviewing later administrative mutations.
    token = browser_session_token()
    publisher.succeed(hub_command(
        "registry container retention show acme/containers", token
    ))
    reviewed(
        publisher,
        "container-retention-set",
        "registry container retention set",
        "acme/containers "
        "--untagged-grace 1h --deleted-tag-history 1h "
        "--recent-manual-tag-revisions 2 --retain-referrers enabled",
        token,
    )

    registry = json.loads(publisher.succeed(
        hub_command("registry show acme/containers", token)
    ))["data"]["registry"]
    registry_version = registry["resource_version"]
    gc_plan = json.loads(publisher.succeed(hub_command(
        "registry container gc plan acme/containers "
        f"--if-version {shlex.quote(registry_version)} "
        "--idempotency-key hub-oci-gc-plan",
        token,
    ), timeout=240))["data"]
    gc_run = gc_plan["run"]
    gc_review = gc_plan["plan"]
    gc_run_id = gc_run["run_id"]
    publisher.succeed(hub_command(
        f"registry container gc get acme/containers {gc_run_id}", token
    ))
    publisher.succeed(hub_command(
        "registry container gc list acme/containers --resource runs", token
    ))
    publisher.succeed(hub_command(
        f"registry container gc list acme/containers --resource blockers "
        f"--run-id {gc_run_id}",
        token,
    ))
    # The catalog roots are traversed successfully across public, shared, and
    # private repositories. The deliberately absent provider inventory keeps
    # the plan failed closed before any candidate or provider effect.
    assert gc_run["state"] == "failed", gc_run
    assert int(gc_run["reachable_object_count"]) > 0, gc_run
    assert any(
        blocker["kind"] == "stale_provider_inventory"
        for blocker in gc_plan["blockers"]
    ), gc_plan
    publisher.fail(hub_command(
        "registry container gc apply "
        f"--plan-id {gc_review['plan_id']} "
        "--confirm-hash sha256:0000000000000000000000000000000000000000000000000000000000000000 "
        "--idempotency-key hub-oci-gc-wrong-confirm --yes",
        token,
    ))
    publisher.fail(hub_command(
        "registry container gc requeue acme/containers missing-run missing-action "
        "--if-version 1 --idempotency-key hub-oci-requeue-missing --yes",
        token,
    ))

    untracked = json.loads(publisher.succeed(hub_command(
        "registry container gc untracked list acme/containers", token
    )))["data"]
    assert not untracked.get("objects", []), untracked
    publisher.fail(hub_command(
        "registry container gc untracked repair plan acme/containers "
        "--placement-id 1 --inventory-generation-id missing-generation "
        "--object-key oci/blobs/sha256/"
        "0000000000000000000000000000000000000000000000000000000000000000 "
        "--if-version 1 --idempotency-key hub-oci-untracked-missing",
        token,
    ))
    publisher.fail(hub_command(
        "registry container gc untracked repair-status missing-repair", token
    ))

    # Purge-fence review is intentionally not applied successfully: the live
    # public tag, catalog identity, and retained container graph are blockers.
    purge = json.loads(publisher.succeed(hub_command(
        "registry container gc purge-fence plan acme/containers "
        f"--action begin --if-version {shlex.quote(registry_version)} "
        "--idempotency-key hub-oci-purge-plan",
        token,
    )))["data"]["plan"]
    publisher.succeed(hub_command(
        f"registry container gc purge-fence status {purge['plan_id']}", token
    ))
    publisher.fail(hub_command(
        "registry container gc purge-fence apply "
        f"--plan-id {purge['plan_id']} "
        "--confirm-hash sha256:0000000000000000000000000000000000000000000000000000000000000000 "
        f"--if-version {shlex.quote(registry_version)} "
        "--idempotency-key hub-oci-purge-wrong-confirm --yes",
        token,
    ))

    # The native Hub inventories the public placement on its maintenance tick.
    # The placement holds the seeded keys plus the published binary cache and
    # git objects, yet a complete generation bound to the current mutation
    # epoch must have enumerated only the blobs, paging at INVENTORY_PAGE_SIZE
    # (16) objects per checkpoint.
    for key in SEEDED_NON_OCI_KEYS:
        hub.succeed(f"test -f {PUBLIC_PLACEMENT_ROOT}/{key}")
    hub.succeed(
        f"test -n \"$(ls {PUBLIC_PLACEMENT_ROOT}/nar)\" "
        f"&& ls {PUBLIC_PLACEMENT_ROOT}/*.narinfo >/dev/null"
    )
    blob_count = int(hub.succeed(
        f"find {PUBLIC_PLACEMENT_ROOT}/oci/blobs/sha256 -type f | wc -l"
    ).strip())
    assert blob_count > 0, blob_count
    SQLITE = f"{SQLITE_PKG}/bin/sqlite3 -readonly -separator ' ' /var/lib/aos-hub/hub.db"
    CURRENT_INVENTORY_QUERY = textwrap.dedent("""
        SELECT inventory.state, inventory.checkpoint_ordinal,
               inventory.object_count, inventory.started_at
        FROM oci_provider_inventory_generations inventory
        JOIN surface_placements placement ON placement.id = inventory.placement_id
        JOIN oci_registry_state registry_state
          ON registry_state.registry_id = inventory.registry_id
        WHERE placement.prefix = 'public'
          AND inventory.state = 'complete'
          AND inventory.captured_mutation_epoch = registry_state.mutation_epoch
        ORDER BY inventory.started_at DESC
        LIMIT 1
    """).strip()
    hub.wait_until_succeeds(
        f"{SQLITE} {shlex.quote(CURRENT_INVENTORY_QUERY)} | grep -q '^complete '",
        timeout=600,
    )
    state, page_count, object_count, started_at = hub.succeed(
        f"{SQLITE} {shlex.quote(CURRENT_INVENTORY_QUERY)}"
    ).split()
    inventory = (state, int(page_count), int(object_count), int(started_at))
    expected_pages = (blob_count + 15) // 16
    assert inventory[0] == "complete", inventory
    assert inventory[3] >= inventory_seeded_at, (inventory, inventory_seeded_at)
    assert inventory[1] == expected_pages, (inventory, expected_pages, blob_count)
    assert inventory[2] == blob_count, (inventory, blob_count)

    # A plan created only to inspect blockers must not hold registry deletion
    # for its whole review lifetime. An empty disposable registry plans with no
    # candidates once the native maintenance loop has inventoried its
    # placement; cancelling that review lets the purge fence and the reviewed
    # registry deletion proceed immediately.
    token = browser_session_token()
    reviewed(
        publisher,
        "gc-cancel-registry-create",
        "registry create",
        "--org acme --name gc-cancel --visibility private",
        token,
    )
    reviewed(
        publisher,
        "gc-cancel-placement-create",
        "placement add",
        "registry:acme/gc-cancel primary --binding instance-default "
        "--prefix gc-cancel --kind complete --desired-state active --read enabled",
        token,
    )
    disposable_placement = json.loads(publisher.succeed(
        hub_command("placement show registry:acme/gc-cancel primary", token)
    ))["data"]["placement"]
    reviewed(
        publisher,
        "gc-cancel-placement-scan",
        "placement scan",
        "registry:acme/gc-cancel primary "
        f"--if-version {shlex.quote(disposable_placement['resource_version'])}",
        token,
        apply_args="--wait --timeout 2m",
        timeout=240,
    )
    disposable_placement = json.loads(publisher.succeed(
        hub_command("placement show registry:acme/gc-cancel primary", token)
    ))["data"]["placement"]
    reviewed(
        publisher,
        "gc-cancel-placement-promote",
        "placement promote",
        "registry:acme/gc-cancel primary "
        f"--if-version {shlex.quote(disposable_placement['resource_version'])}",
        token,
    )

    # Planning first creates the registry's mutation state and fails closed
    # until the next maintenance pass inventories the placement, so retry with
    # fresh plan keys until one review is planned. Failed plans never block;
    # the pause keeps the retry from flooding the Hub with failed reviews.
    publisher.wait_until_succeeds(
        "{ "
        + hub_command(
            "registry container gc plan acme/gc-cancel --if-version 0 "
            "--idempotency-key hub-oci-gc-diagnostic-$(date +%s%N)",
            token,
        )
        + " > /tmp/hub-oci-gc-diagnostic.json"
        + f" && {JQ} -e '.data.run.state == \"planned\"' /tmp/hub-oci-gc-diagnostic.json; "
        + "} || { sleep 10; false; }",
        timeout=420,
    )
    diagnostic = json.loads(
        publisher.succeed("cat /tmp/hub-oci-gc-diagnostic.json")
    )["data"]["run"]
    # ProtoJSON omits zero-valued fields, so an empty plan has no count.
    assert int(diagnostic.get("candidate_object_count", 0)) == 0, diagnostic
    # Inventory waits can outlive the session JWT used to create the review.
    token = browser_session_token()

    disposable_version = json.loads(publisher.succeed(
        hub_command("registry show acme/gc-cancel", token)
    ))["data"]["registry"]["resource_version"]
    disposable_fence = json.loads(publisher.succeed(hub_command(
        "registry container gc purge-fence plan acme/gc-cancel "
        f"--action begin --if-version {shlex.quote(disposable_version)} "
        "--idempotency-key hub-oci-gc-cancel-fence-plan",
        token,
    )))["data"]["plan"]
    disposable_fence_version = next(
        value.removeprefix("resource_version=")
        for value in disposable_fence["input_versions"]
        if value.startswith("resource_version=")
    )

    def apply_disposable_fence(label):
        return hub_command(
            "registry container gc purge-fence apply "
            f"--plan-id {disposable_fence['plan_id']} "
            f"--confirm-hash {disposable_fence['confirmation_hash']} "
            f"--if-version {shlex.quote(disposable_fence_version)} "
            f"--idempotency-key {label} --yes",
            token,
        )

    # The unexpired planned review is GC work, so the fence fails closed.
    publisher.fail(apply_disposable_fence("hub-oci-gc-cancel-fence-blocked"))

    cancel_command = hub_command(
        f"registry container gc cancel acme/gc-cancel {diagnostic['run_id']} "
        f"--if-version {shlex.quote(diagnostic['resource_version'])} "
        "--idempotency-key hub-oci-gc-cancel",
        token,
    )
    cancelled = json.loads(publisher.succeed(cancel_command))["data"]["run"]
    assert cancelled["state"] == "aborted", cancelled
    assert cancelled["failure"] == "cancelled by operator before apply", cancelled
    replayed = json.loads(publisher.succeed(cancel_command))["data"]["run"]
    assert replayed == cancelled, (replayed, cancelled)
    publisher.fail(hub_command(
        "registry container gc apply "
        f"--plan-id {diagnostic['run_id']} "
        f"--confirm-hash {diagnostic['confirmation_hash']} "
        "--idempotency-key hub-oci-gc-apply-cancelled --yes",
        token,
    ))
    aborted_runs = json.loads(publisher.succeed(hub_command(
        "registry container gc list acme/gc-cancel --resource runs --state aborted",
        token,
    )))["data"]["runs"]
    assert any(
        run["run_id"] == diagnostic["run_id"] for run in aborted_runs
    ), aborted_runs

    publisher.succeed(apply_disposable_fence("hub-oci-gc-cancel-fence-apply"))
    publisher.wait_until_succeeds(
        hub_command(
            f"registry container gc purge-fence status {disposable_fence['plan_id']}",
            token,
        )
        + f" | {JQ} -e '.data.fence.post_fence_inventory_ready == true'",
        timeout=360,
    )
    # Deletion runs as an operation; --wait returns once it has succeeded and
    # reuses the operator's fence instead of acquiring another.
    reviewed(
        publisher,
        "gc-cancel-registry-delete",
        "registry delete",
        f"acme/gc-cancel --if-version {shlex.quote(disposable_version)}",
        token,
        apply_args="--wait --timeout 3m",
        timeout=240,
    )
    publisher.fail(hub_command("registry show acme/gc-cancel", token))

    # Instance-owned OCI root routes. The public registry-bound root route is
    # converted in place: the host keeps its permanent URL reservation, the
    # default registry keeps answering unnamespaced references, and the enabled
    # registry namespace additionally serves
    # `<host>/<registry-slug>/<repository>:<tag>` to unmodified clients.
    token = browser_session_token()
    public_route = next(
        item
        for item in json.loads(publisher.succeed(
            hub_command("route list registry:acme/containers", token)
        ))["data"]["routes"]
        if item["stable_id"] == "oci-public-route"
    )
    converted = reviewed(
        publisher,
        "oci-public-convert",
        "instance oci-route convert",
        "oci-public-route --stable-id oci-public-instance "
        f"--if-version {shlex.quote(public_route['resource_version'])}",
        token,
    )["data"]["result"]["route"]
    assert converted["stable_id"] == "oci-public-instance", converted
    assert converted["spec"]["default_registry"] == "acme/containers", converted
    assert converted["spec"]["enabled"], converted
    assert converted["ready"], converted
    instance_url = converted["canonical_rendered_url"]
    assert instance_url.startswith("https://hub:8443"), converted
    assert not any(
        item["stable_id"] == "oci-public-route"
        for item in json.loads(publisher.succeed(
            hub_command("route list registry:acme/containers", token)
        ))["data"]["routes"]
    )
    instance_routes = json.loads(publisher.succeed(
        hub_command("instance oci-route list", token)
    ))["data"]["routes"]
    assert [item["stable_id"] for item in instance_routes] == [
        "oci-public-instance"
    ], instance_routes
    namespace = json.loads(publisher.succeed(hub_command(
        "registry container namespace show acme/containers", token
    )))["data"]["namespace"]
    assert namespace["enabled"], namespace
    registry = json.loads(publisher.succeed(
        hub_command("registry show acme/containers", token)
    ))["data"]["registry"]
    assert registry["oci_distribution_origin"].rstrip("/") == OCI, registry
    assert registry["oci_repository_namespace"] == "acme/containers", registry

    # Unmodified clients push and pull the namespaced reference; the registry
    # keeps serving the unnamespaced form as the route's default registry.
    namespaced_push = json.loads(publisher.succeed(
        f"HOME=/var/lib/aos-oci-publisher {AOS} "
        f"--json --progress off --color never container push {DELIVERY_LAYOUT} "
        "hub:8443/acme/containers/aos:namespaced --hub https://hub:8443 "
        f"--token {shlex.quote(token)}",
        timeout=900,
    ))
    assert namespaced_push["index_digest"] == root_digest, namespaced_push
    tags = json.loads(publisher.succeed(hub_command(
        "registry container tag list acme/containers aos", token
    )))["data"]["tags"]
    namespaced_tag = next(item for item in tags if item["tag"] == "namespaced")
    assert namespaced_tag["digest"] == root_digest, namespaced_tag
    stable_tag = next(item for item in tags if item["tag"] == "stable")
    namespaced_publish = json.loads(publisher.succeed(
        f"HOME=/var/lib/aos-oci-publisher {AOS} "
        "--json --progress off --color never container publish aos "
        "hub:8443/acme/containers/aos:stable "
        "--release /var/tmp/container-final/container-release.json "
        "--release-layout /var/tmp/container-final/layout "
        "--signature-input /var/tmp/container-final/signature-input.json "
        "--registry acme/containers "
        "--registry-origin https://hub:8443 "
        f"--registry-token {shlex.quote(token)} "
        f"--hub {HUB} --token {shlex.quote(token)} "
        f"--expected-tag-resource-version {shlex.quote(stable_tag['resource_version'])} "
        f"--expected-tag-digest {shlex.quote(stable_tag['digest'])} "
        "--idempotency-key hub-oci-namespaced-commit",
        timeout=900,
    ))
    assert namespaced_publish["verification"] == "verified", namespaced_publish
    assert namespaced_publish["index_digest"] == signed_root, namespaced_publish
    consumer.succeed(
        f"{CURL} -fsS {OCI}/v2/acme/containers/aos/tags/list | {JQ} -e "
        + shlex.quote(
            '.name == "acme/containers/aos" '
            'and (.tags | index("namespaced")) '
            'and (.tags | index("stable"))'
        )
    )
    consumer.succeed(
        f"{AOS} --json --progress off --color never container pull "
        "hub:8443/acme/containers/aos:namespaced --hub https://hub:8443 "
        "--platform linux/amd64 --format oci-layout "
        "--output /var/tmp/aos-namespaced-tag",
        timeout=900,
    )
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 "
        "hub:8443/acme/containers/aos:namespaced",
        timeout=900,
    )
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 "
        "hub:8443/acme/containers/aos:stable",
        timeout=900,
    )
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 "
        f"hub:8443/acme/containers/aos@{root_digest}",
        timeout=900,
    )
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 hub:8443/aos:namespaced",
        timeout=900,
    )
    consumer.fail(
        f"{NERDCTL} pull --platform linux/amd64 hub:8443/acme/missing/aos:latest"
    )
    consumer.fail(f"{CURL} -fsS {OCI}/v2/acme/containers/tags/list")

    # The private host still carries its registry-bound root route, so its
    # root URL reservation is burned. Binding it to an instance route is a
    # reviewed instance-administration decision, never an implicit takeover.
    private_generation = endpoint_generations["oci-private"]
    private_instance_add_args = (
        "--stable-id oci-private-instance "
        f"--endpoint oci-private --endpoint-generation {private_generation} "
        "--access hub-auth --default-registry acme/containers-private --enabled"
    )
    publisher.fail(hub_command(
        f"instance oci-route add plan {private_instance_add_args}",
        token,
        "--idempotency-key oci-private-instance-burned-plan",
    ))
    private_instance = reviewed(
        publisher,
        "oci-private-instance-create",
        "instance oci-route add",
        private_instance_add_args + " --bind-existing-reservation",
        token,
    )["data"]["result"]["route"]
    assert private_instance["ready"], private_instance
    assert "hub_auth" in private_instance["spec"]["access_policy"], private_instance
    reviewed(
        publisher,
        "containers-private-namespace-enable",
        "registry container namespace enable",
        "acme/containers-private",
        token,
    )
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 "
        "192.168.50.11:8443/acme/containers-private/aos:private",
        timeout=900,
    )
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 192.168.50.11:8443/aos:private",
        timeout=900,
    )
    consumer.fail(
        f"{CURL} -fsS {PRIVATE_OCI}/v2/acme/containers-private/aos/tags/list"
    )
    private_oci_token = json.loads(consumer.succeed(
        f"{CURL} -fsS -H {shlex.quote(f'Authorization: Bearer {client_bearer}')} "
        f"'{PRIVATE_OCI}/v2/token?service=192.168.50.11:8443&scope=repository:acme/containers-private/aos:pull'"
    ))["token"]
    consumer.succeed(
        f"{CURL} -fsS -H {shlex.quote(f'Authorization: Bearer {private_oci_token}')} "
        f"{PRIVATE_OCI}/v2/acme/containers-private/aos/tags/list | {JQ} -e "
        + shlex.quote('.name == "acme/containers-private/aos"')
    )

    # Namespace exposure blocks catalog retirement exactly like an enabled
    # registry-bound OCI route.
    token = browser_session_token()
    registry = json.loads(publisher.succeed(
        hub_command("registry show acme/containers", token)
    ))["data"]["registry"]
    retirement = json.loads(publisher.succeed(hub_command(
        "registry container gc plan acme/containers --retire-registry "
        f"--if-version {shlex.quote(registry['resource_version'])} "
        "--idempotency-key hub-oci-namespace-retirement-plan",
        token,
    ), timeout=240))["data"]
    assert retirement["run"]["state"] == "failed", retirement
    assert any(
        blocker["kind"] == "oci_route_enabled" for blocker in retirement["blockers"]
    ), retirement

    # Registry deletion never touches instance routes: an enabled namespace
    # refuses deletion, and deleting the registry afterwards leaves the host
    # route serving every other registry.
    reviewed(
        publisher,
        "scratch-registry-create",
        "registry create",
        "--org acme --name scratch --visibility public",
        token,
    )
    reviewed(
        publisher,
        "scratch-namespace-enable",
        "registry container namespace enable",
        "acme/scratch",
        token,
    )
    scratch = json.loads(publisher.succeed(
        hub_command("registry show acme/scratch", token)
    ))["data"]["registry"]
    blocked_delete = json.loads(publisher.succeed(hub_command(
        f"registry delete plan acme/scratch --if-version {shlex.quote(scratch['resource_version'])}",
        token,
        "--idempotency-key scratch-delete-blocked-plan",
    )))["data"]["plan"]
    publisher.fail(hub_command(
        "registry delete apply",
        token,
        f"--plan-id {shlex.quote(blocked_delete['plan_id'])} "
        f"--confirm-hash {shlex.quote(blocked_delete['confirmation_hash'])} "
        "--yes --idempotency-key scratch-delete-blocked-apply",
    ))
    publisher.succeed(hub_command("registry show acme/scratch", token))
    reviewed(
        publisher,
        "scratch-namespace-disable",
        "registry container namespace disable",
        "acme/scratch",
        token,
    )
    scratch = json.loads(publisher.succeed(
        hub_command("registry show acme/scratch", token)
    ))["data"]["registry"]
    scratch_fence = json.loads(publisher.succeed(hub_command(
        "registry container gc purge-fence plan acme/scratch "
        f"--action begin --if-version {shlex.quote(scratch['resource_version'])} "
        "--idempotency-key scratch-purge-plan",
        token,
    )))["data"]["plan"]
    publisher.succeed(hub_command(
        "registry container gc purge-fence apply "
        f"--plan-id {shlex.quote(scratch_fence['plan_id'])} "
        f"--confirm-hash {shlex.quote(scratch_fence['confirmation_hash'])} "
        f"--if-version {shlex.quote(scratch['resource_version'])} "
        "--idempotency-key scratch-purge-apply --yes",
        token,
    ))
    scratch = json.loads(publisher.succeed(
        hub_command("registry show acme/scratch", token)
    ))["data"]["registry"]
    # Deletion runs as an operation; --wait returns once it has succeeded.
    reviewed(
        publisher,
        "scratch-registry-delete",
        "registry delete",
        f"acme/scratch --if-version {shlex.quote(scratch['resource_version'])}",
        token,
        apply_args="--wait --timeout 3m",
        timeout=240,
    )
    publisher.fail(hub_command("registry show acme/scratch", token))
    surviving = json.loads(publisher.succeed(
        hub_command("instance oci-route show oci-public-instance", token)
    ))["data"]["route"]
    assert surviving["canonical_rendered_url"] == instance_url, surviving
    assert surviving["ready"], surviving
    assert surviving["resource_version"] == converted["resource_version"], surviving
    consumer.succeed(f"{CURL} -fsS {OCI}/v2/")
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 "
        "hub:8443/acme/containers/aos:namespaced",
        timeout=900,
    )
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 hub:8443/aos:latest",
        timeout=900,
    )

    # A disabled instance route hands /v2 back to the registry-bound root
    # route of the same host; removal requires the disabled state and keeps
    # the host reservation bound to the instance.
    private_instance = json.loads(publisher.succeed(
        hub_command("instance oci-route show oci-private-instance", token)
    ))["data"]["route"]
    publisher.fail(hub_command(
        "instance oci-route remove plan oci-private-instance "
        f"--if-version {shlex.quote(private_instance['resource_version'])}",
        token,
        "--idempotency-key oci-private-instance-remove-enabled-plan",
    ))
    private_instance = reviewed(
        publisher,
        "oci-private-instance-disable",
        "instance oci-route update",
        "oci-private-instance --disable "
        f"--if-version {shlex.quote(private_instance['resource_version'])}",
        token,
    )["data"]["result"]["route"]
    # ProtoJSON omits false booleans, so a disabled route has no flag.
    assert not private_instance["spec"].get("enabled", False), private_instance
    consumer.succeed(
        f"{NERDCTL} pull --platform linux/amd64 192.168.50.11:8443/aos:private",
        timeout=900,
    )
    consumer.fail(
        f"{NERDCTL} pull --platform linux/amd64 "
        "192.168.50.11:8443/acme/containers-private/aos:private"
    )
    reviewed(
        publisher,
        "oci-private-instance-remove",
        "instance oci-route remove",
        "oci-private-instance "
        f"--if-version {shlex.quote(private_instance['resource_version'])}",
        token,
    )
    publisher.fail(hub_command("instance oci-route show oci-private-instance", token))
    publisher.fail(hub_command(
        "instance oci-route add plan --stable-id oci-private-instance-again "
        f"--endpoint oci-private --endpoint-generation {private_generation} "
        "--access hub-auth",
        token,
        "--idempotency-key oci-private-instance-again-plan",
    ))

    # The published registry's deletion review reports its structured
    # blockers, and the apply is refused with the same breakdown.
    blocked = json.loads(publisher.succeed(hub_command(
        f"registry delete plan acme/containers --if-version {shlex.quote(registry_version)}",
        token,
        "--idempotency-key hub-oci-delete-blocked-plan",
    )))["data"]
    readiness = blocked["readiness"]
    assert readiness["verdict"] == "blocked", readiness
    assert int(readiness["blockers"]["repositories"]) > 0, readiness
    assert any(
        "OCI repositories" in reason for reason in readiness["blocking_reasons"]
    ), readiness
    status, refused_stdout, refused_stderr = publisher.execute(hub_command(
        "registry delete apply",
        token,
        " ".join([
            "--plan-id", shlex.quote(blocked["plan"]["plan_id"]),
            "--confirm-hash", shlex.quote(blocked["plan"]["confirmation_hash"]),
            "--idempotency-key hub-oci-delete-blocked-apply --yes --wait",
        ]),
    ) + " 2>&1")
    refused = (refused_stdout + refused_stderr).decode("utf-8", errors="replace")
    assert status != 0, refused
    assert "failed_precondition" in refused and "OCI repositories" in refused, refused
    publisher.succeed(hub_command("registry show acme/containers", token))

    # An empty registry whose placement was never scanned or inventoried is
    # deleted by one reviewed apply: the operation scans, fences, collects a
    # fresh empty inventory, and deletes without any other operator step.
    reviewed(
        publisher,
        "oneclick-registry-create",
        "registry create",
        "--org acme --name oneclick --visibility public",
        token,
    )
    reviewed(
        publisher,
        "oneclick-placement-create",
        "placement add",
        "registry:acme/oneclick primary --binding instance-default "
        "--prefix oneclick --kind complete --desired-state active --read enabled",
        token,
    )
    oneclick = json.loads(publisher.succeed(
        hub_command("registry show acme/oneclick", token)
    ))["data"]["registry"]
    planned = json.loads(publisher.succeed(hub_command(
        "registry delete plan acme/oneclick "
        f"--if-version {shlex.quote(oneclick['resource_version'])}",
        token,
        "--idempotency-key hub-oci-delete-oneclick-plan",
    )))["data"]
    assert planned["readiness"]["verdict"] == "automatic", planned
    assert not planned["readiness"].get("blocking_reasons"), planned
    deleted = json.loads(publisher.succeed(hub_command(
        "registry delete apply",
        token,
        " ".join([
            "--plan-id", shlex.quote(planned["plan"]["plan_id"]),
            "--confirm-hash", shlex.quote(planned["plan"]["confirmation_hash"]),
            "--idempotency-key hub-oci-delete-oneclick-apply --yes --wait --timeout 3m",
        ]),
    ), timeout=240))["data"]
    assert deleted["operation"]["operation"]["state"] == "succeeded", deleted
    assert deleted["deletion"]["phase"] == "deleted", deleted
    assert deleted["deletion"]["fence_acquired"] is True, deleted
    publisher.fail(hub_command("registry show acme/oneclick", token))
