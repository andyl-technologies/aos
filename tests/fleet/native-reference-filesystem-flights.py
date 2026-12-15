"""Runs native filesystem/configuration/firewall flights with live domain oracles.

Every selected effect is a concrete controlled fixture resource. Removal uses
its authenticated predecessor graph and explicit retirement; independent
foreign resources never pass through the selected backend invocation.
"""

import hashlib
import shlex

from _native_reference_flights_common import (
    ALL_FLIGHT_SCENARIOS,
    INTERRUPTION_SCENARIOS,
    PENDING_SCENARIOS,
    PERSISTENT_RETAINED_SCENARIOS,
    REJECTION_SCENARIOS,
    RETAINED_SCENARIOS,
    cell_slug,
    run_dependency_barrier,
    run_guest_oracle,
    run_pending_flight,
    run_retained_flight,
    select_unique_effect,
    supports_common_action,
    worktree_path,
)

DIRECTORY_OPERATIONS = {"directory", "allocate", "persistentAllocate", "entry"}
SCENARIOS = ALL_FLIGHT_SCENARIOS
ROOT = "/var/lib/aos/native-domain-qualification"


def supports(cell, adapter, graph):
    """Accepts only concrete operations with implemented substrate observations."""
    operation = cell["operation"]
    pair = (operation["ability"], operation["name"])
    scenario = cell["scenario"]["id"]
    if scenario in PERSISTENT_RETAINED_SCENARIOS and pair != ("filesystem", "persistentAllocate"):
        return False
    supported_pair = (
        (pair[0] == "filesystem" and pair[1] in DIRECTORY_OPERATIONS)
        or pair in {("configuration", "file"), ("networkPolicy", "ruleset")}
    )
    return supported_pair and supports_common_action(cell, SCENARIOS)


def guest_oracle(request):
    """Executes source-backed observations inside the actual resource-owning guest."""
    return run_guest_oracle(
        runtime,
        PYTHON,
        NATIVE_FILESYSTEM_ORACLE_SOURCE,
        "<native-domain-oracle>",
        request,
    )


def selected_effect(graph, ability, operation, adapter):
    """Requires one actual fixture identity with the retained matrix handler."""
    return select_unique_effect(
        graph,
        lambda node: (
            node["identity"][-3:-1] == [ability, operation]
            and node["handler"] == adapter["handler"]
            and (ability == "networkPolicy" or node["identity"][-1] == "native-qualification")
        ),
        "native domain fixture has no unique selected effect",
    )


def dependency_effect(graph, operation, relationship):
    """Selects the independently authored marker in the original checked graph."""
    expected = ["nativeDependencyBarrier", "ensure", relationship + "-" + operation]
    return select_unique_effect(
        graph,
        lambda node: node["identity"][-3:] == expected,
        "controlled dependency has no unique original marker",
    )


def _setup_foreign_witness(ability, operation, slug, scenario):
    """Creates an independent foreign sentinel and returns its oracle request."""
    firewall = ability == "networkPolicy"
    configuration = ability == "configuration"
    selected = f"{ROOT}-{operation}"
    foreign = "aos_qualification_" + slug if firewall else f"{ROOT}-foreign-{slug}"
    if firewall:
        runtime.succeed(f"{NFT} add table inet {foreign}")
        runtime.succeed(f"{NFT} add chain inet {foreign} independent")
        runtime.succeed(f"{NFT} add rule inet {foreign} independent tcp dport 18193 accept")
        request = {"domain": "firewall", "nft": NFT, "foreign": foreign}
    else:
        runtime.succeed(f"{COREUTILS}/install -m 0600 /dev/null {shlex.quote(foreign)}")
        runtime.succeed(
            f"{COREUTILS}/printf 'independent-foreign-witness\\n' > {shlex.quote(foreign)}"
        )
        request = {
            "domain": "configuration" if configuration else "filesystem",
            "selected": selected,
            "foreign": foreign,
        }
    request["identity"] = (
        scenario in PENDING_SCENARIOS | RETAINED_SCENARIOS | {"reject-foreign-resource-mutation"}
        and scenario != "expire-invocation-deadline"
    )
    return selected, foreign, request


def _prepare_rollout_predecessor(unit, effect, predecessor, adapter, firewall, configuration, observe):
    """Establishes a distinct admitted predecessor revision for rollout-durability cells."""
    original_input = predecessor["nodes"][effect]["input"]
    if firewall:
        original_ports = set(original_input["allowedTCP"])
        old_port = next(port for port in (18191, 18194) if port not in original_ports)
        settings = {"aos": {"nativeDomainQualification": {"firewallPort": old_port}}}
    elif configuration:
        settings = {"aos": {"nativeDomainQualification": {"content": "native-domain-predecessor\n"}}}
    else:
        old_mode = "0711" if original_input["mode"] != "0711" else "0700"
        settings = {"aos": {"nativeDomainQualification": {"mode": old_mode}}}
    old_worktree = write_reference_worktree(
        worktree_path(unit, "predecessor"),
        settings,
        extra_module=OBSERVER_HOST_MODULE,
    )
    apply_reference(old_worktree, unit + "-prepare")
    old_node = current_reference_graph()["nodes"].get(effect)
    if (
        old_node is None
        or old_node["handler"] != adapter["handler"]
        or old_node["revision"] == predecessor["nodes"][effect]["revision"]
    ):
        raise RuntimeError("update predecessor has no distinct admitted revision with the selected handler")
    old_reading = observe()["selected"]
    if not old_reading.get("claimMatches") or old_reading.get("owners") != [effect]:
        raise RuntimeError("update predecessor lacks independent matching ownership")


def _build_rejection_conflict(scenario, action, firewall, configuration, selected, baseline, observe):
    """Builds the expected live reading and conflict injector for rejection flights."""
    dispatched_removal = scenario == "reject-uncertain-recovery" and action == "remove"
    unclaimed_conflict = dispatched_removal or (
        scenario in {"fail-manager-after-dispatch-attempt", "reject-foreign-resource-mutation"}
        and action == "apply"
    )
    if firewall:
        expected = dict(baseline, claimMatches=False)

        def inject():
            if unclaimed_conflict:
                runtime.succeed(f"{NFT} add table inet aos_filter")
                runtime.succeed(
                    f"{NFT} 'add chain inet aos_filter input {{ type filter hook input priority 0; policy accept; }}'"
                )
            runtime.succeed(f"{NFT} add rule inet aos_filter input tcp dport 18192 accept")

        if unclaimed_conflict:
            expected = {
                "exists": True, "owners": [], "policies": {"input": "accept"},
                "tcp": [18192], "udp": [], "claimMatches": False,
            }
        else:
            expected["tcp"] = sorted(set(baseline["tcp"]) | {18192})
    elif configuration:
        expected = dict(
            baseline,
            digest="sha256:" + hashlib.sha256(b"foreign-selected-drift\n").hexdigest(),
            claimMatches=False,
        )

        def inject():
            runtime.succeed(
                f"{COREUTILS}/printf 'foreign-selected-drift\\n' > {shlex.quote(selected)}; "
                f"{COREUTILS}/chmod 0640 {shlex.quote(selected)}"
            )
    else:
        expected = dict(baseline, mode="0711", claimMatches=False)

        def inject():
            runtime.succeed(
                f"if test -e {shlex.quote(selected)}; then "
                f"{COREUTILS}/mv {shlex.quote(selected)} {shlex.quote(selected + '-displaced')}; fi; "
                f"{COREUTILS}/mkdir -m 0711 {shlex.quote(selected)}"
            )
    if unclaimed_conflict:
        expected["owners"] = []
    if scenario == "reject-foreign-resource-mutation":
        mutate = inject

        def inject():
            mutate()
            # Capture the real foreign target before dispatch. Refusal must
            # preserve its complete inode or kernel identity rather than merely
            # matching the original requested mode or ports.
            foreign_target = observe()["selected"]
            if foreign_target.get("claimMatches") is not False:
                raise RuntimeError("foreign target still matches its original backend claim")
            expected.clear()
            expected.update(foreign_target)

    return expected, inject


def run_cell(cell, adapter, graph):
    """Collects real interruption/rejection receipts and independent live state."""
    if not supports(cell, adapter, graph):
        raise RuntimeError("native domain cell has no implemented concrete proof")
    ability = cell["operation"]["ability"]
    operation = cell["operation"]["name"]
    slug = cell_slug(cell)
    unit = "native-domain-" + slug
    baseline_worktree = write_reference_worktree(
        worktree_path(unit, "baseline"),
        extra_module=OBSERVER_HOST_MODULE,
    )
    apply_reference(baseline_worktree, unit + "-baseline")
    predecessor = current_reference_graph()
    effect = selected_effect(predecessor, ability, operation, adapter)
    admitted_effect = selected_effect(graph, ability, operation, adapter)
    if predecessor["nodes"][effect] != graph["nodes"][admitted_effect]:
        raise RuntimeError("controlled baseline differs from its original selected target")

    scenario = cell["scenario"]["id"]
    firewall = ability == "networkPolicy"
    configuration = ability == "configuration"
    selected, foreign, request = _setup_foreign_witness(ability, operation, slug, scenario)
    observe = lambda: guest_oracle(request)
    baseline = observe()["selected"]
    if not baseline.get("claimMatches") or baseline.get("owners") != [effect]:
        raise RuntimeError("controlled baseline lacks matching independent backend ownership")

    removal = {"aos": {"activation": {"retire": [effect]}}}
    if firewall:
        removal["aos"]["networkPolicy"] = {"enable": False}
    else:
        removal["aos"]["nativeDomainQualification"] = {"enabled": {operation: False}}
    if scenario == "block-dependent-effect" and cell["action"] == "remove":
        # Remove the independently authored parent declaration as well. Native
        # retirement reverses the original graph edge, so a failed selected
        # removal must leave that real prerequisite marker untouched.
        removal["aos"].setdefault("nativeDomainQualification", {})["dependencyParents"] = {operation: False}
    removal_worktree = write_reference_worktree(
        worktree_path(unit, "removed"),
        removal,
        extra_module=OBSERVER_HOST_MODULE,
    )

    if scenario in RETAINED_SCENARIOS:
        candidate = baseline_worktree
        expected = dict(baseline)
        if scenario != "activate-retained-target":
            orphan = {"aos": {"nativeDomainQualification": {"enabled": {operation: False}}}}
            orphan_worktree = write_reference_worktree(
                worktree_path(unit, "orphan"), orphan, extra_module=OBSERVER_HOST_MODULE,
            )
            candidate = orphan_worktree
            if scenario == "retire-explicit-persistent-target":
                apply_reference(orphan_worktree, unit + "-orphan")
                if observe()["selected"] != baseline:
                    raise RuntimeError("persistent orphan changed its original owned resource")
                candidate = removal_worktree
                expected = {"exists": False, "owners": []}
        run_retained_flight(
            NATIVE_FLIGHT, NATIVE_BUILDER, cell, effect, candidate, unit, predecessor, observe, expected
        )
        return

    if cell["action"] == "apply":
        if cell["scenario"].get("family") == "rollout-durability":
            _prepare_rollout_predecessor(
                unit, effect, predecessor, adapter, firewall, configuration, observe
            )
        else:
            apply_reference(removal_worktree, unit + "-prepare")
            if observe()["selected"] != {"exists": False, "owners": []}:
                raise RuntimeError("controlled resource was not released before creation flight")
        candidate = baseline_worktree
        expected = dict(baseline)
    else:
        candidate = removal_worktree
        expected = {"exists": False, "owners": []}

    flight = NATIVE_FLIGHT.NativeFlight(
        cell, effect, candidate, unit,
        predecessor if cell["action"] == "remove" or scenario == "block-dependent-effect" else None,
    )

    if scenario == "block-dependent-effect":
        relationship = "child" if cell["action"] == "apply" else "parent"
        dependent = dependency_effect(predecessor, operation, relationship)
        dependency_request = {
            "domain": "dependency",
            "selected": "/var/lib/aos/native-dependency-barrier/" + relationship + "-" + operation,
            "witness": request,
        }

        def observe_dependent():
            reading = guest_oracle(dependency_request)
            selected_marker = reading["selected"]
            exists = cell["action"] == "remove"
            if selected_marker.get("exists") != exists or selected_marker.get("owners") != ([dependent] if exists else []):
                raise RuntimeError("dependency marker differs from its independently owned action baseline")
            return reading

        run_dependency_barrier(
            NATIVE_FLIGHT, NATIVE_BUILDER, flight, observe, expected, dependent, observe_dependent
        )
        return

    if scenario in PENDING_SCENARIOS:
        unchanged = observe()["selected"]
        is_deadline = scenario == "expire-invocation-deadline"
        # For deadlines, the original admitted wrapper completes real convergence
        # and then holds this invocation's transport until the manager deadline.
        run_pending_flight(
            NATIVE_FLIGHT,
            NATIVE_BUILDER,
            flight,
            observe,
            expected if is_deadline else unchanged,
            arm_response=is_deadline,
        )
        return

    if scenario in REJECTION_SCENARIOS:
        expected, inject = _build_rejection_conflict(
            scenario, cell["action"], firewall, configuration, selected, baseline, observe
        )
        NATIVE_FLIGHT.run_rejection(flight, NATIVE_BUILDER, observe, expected, inject)
        return  # The dedicated rejection guest retains its pending journal as evidence.

    NATIVE_FLIGHT.run(flight, NATIVE_BUILDER, observe, expected)
    # Restore through the normal manager. Foreign sentinels are removed only by
    # their independent fixture owner after the complete isolation observation.
    apply_reference(baseline_worktree, unit + "-restore")
    runtime.succeed(
        f"{NFT} delete table inet {foreign}" if firewall else f"{COREUTILS}/rm {shlex.quote(foreign)}"
    )
