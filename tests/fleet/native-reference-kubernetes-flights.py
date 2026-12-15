"""Runs native Kubernetes flights against independent API and physical oracles.

The cluster remains running while a disposable ConfigMap or configuration file
changes. Removal selects its retained predecessor graph; unrelated cluster
objects and configuration files remain under a separate fixture owner.
"""

import hashlib
import shlex

from _native_reference_flights_common import (
    ALL_FLIGHT_SCENARIOS,
    PERSISTENT_RETAINED_SCENARIOS,
    REJECTION_SCENARIOS,
    cell_slug,
    content_digest,
    run_dependency_barrier,
    run_guest_oracle,
    run_pending_flight,
    run_retained_flight,
    select_unique_effect,
    supports_common_action,
    worktree_path,
)

OPERATIONS = {("kubernetes", "ensure"), ("k3sConfiguration", "ensure")}
SCENARIOS = ALL_FLIGHT_SCENARIOS
KUBECONFIG = "/etc/rancher/k3s/k3s.yaml"
SELECTED_OBJECT = "native-qualification-owned"
SELECTED_CONFIGURATION = "/run/aos/k3s/qualification.json"
FOREIGN_OWNER = "sha256:" + "b" * 64


def supports(cell, adapter, graph):
    """Accepts only cells with an implemented conservative native proof route."""
    pair = (cell["operation"]["ability"], cell["operation"]["name"])
    return pair in OPERATIONS and supports_common_action(cell, SCENARIOS)


def observe_guest(request):
    """Runs the source-backed domain oracle inside the actual cluster guest."""
    return run_guest_oracle(
        runtime,
        PYTHON,
        KUBERNETES_ORACLE_SOURCE,
        "<native-kubernetes-oracle>",
        request,
    )


def selected_effect(graph, adapter, ability):
    return select_unique_effect(
        graph,
        lambda node: (
            node["identity"][-3:] == [ability, "ensure", "native-qualification"]
            and node["handler"] == adapter["handler"]
        ),
        "Kubernetes cohort lacks a unique controlled native effect",
    )


def _assert_authored_baseline(kubernetes, target_expected):
    """Verifies the live baseline matches the explicitly authored matrix target."""
    if kubernetes:
        declared_digest = content_digest({"data": {"message": "baseline"}, "binaryData": {}})
        if target_expected["contentDigest"] != declared_digest:
            raise RuntimeError("Kubernetes baseline differs from the explicitly authored target")
    else:
        declared_digest = content_digest({
            "flannel-backend": "vxlan",
            "disable-network-policy": False,
            "disable-kube-proxy": False,
            "node-label": ["qualification.andyl.com/generation=baseline"],
        })
        if target_expected["digest"] != declared_digest:
            raise RuntimeError("K3s baseline differs from the explicitly authored target")


def run_cell(cell, adapter, graph):
    """Collects real interrupted manager flights with an explicit expected target."""
    if not supports(cell, adapter, graph):
        raise RuntimeError("Kubernetes cell has no implemented native observation route")
    slug = cell_slug(cell)
    unit = "native-kubernetes-" + slug
    baseline_worktree = write_reference_worktree(
        worktree_path(unit, "baseline"), extra_module=OBSERVER_HOST_MODULE
    )
    apply_reference(baseline_worktree, unit + "-baseline")
    predecessor = current_reference_graph()
    ability = cell["operation"]["ability"]
    effect = selected_effect(predecessor, adapter, ability)
    kubernetes = ability == "kubernetes"
    foreign = "native-qualification-foreign-" + slug if kubernetes else f"/run/aos/k3s/foreign-{slug}.json"
    if kubernetes:
        runtime.succeed(
            f"{KUBECTL} --kubeconfig {KUBECONFIG} --namespace default "
            f"create configmap {foreign} --from-literal=message=foreign"
        )
        request = {
            "domain": ability, "kubectl": KUBECTL, "kubeconfig": KUBECONFIG,
            "namespace": "default", "selected": SELECTED_OBJECT, "foreign": foreign,
        }
    else:
        runtime.succeed(
            f"{COREUTILS}/printf '%s' '{{\"foreign\":true}}' > {shlex.quote(foreign)}; "
            f"{COREUTILS}/chmod 0600 {shlex.quote(foreign)}"
        )
        request = {"domain": ability, "selected": SELECTED_CONFIGURATION, "foreign": foreign}
    observe = lambda: observe_guest(request)
    baseline = observe()["selected"]
    if not baseline["exists"] or len(baseline["owners"]) != 1 or (not kubernetes and not baseline["claimMatches"]):
        raise RuntimeError("controlled Kubernetes baseline lacks independent physical ownership")

    # The immutable matrix describes the target. A separate retained source
    # establishes a real changed predecessor before applying that exact target.
    target_expected = dict(baseline)
    _assert_authored_baseline(kubernetes, target_expected)

    settings = {"aos": {"nativeKubernetesQualification": {}}}
    target = settings["aos"]["nativeKubernetesQualification"]
    scenario = cell["scenario"]["id"]
    if scenario == "activate-retained-target":
        candidate = write_reference_worktree(
            worktree_path(unit, "reuse"), extra_module=OBSERVER_HOST_MODULE
        )
        run_retained_flight(
            NATIVE_FLIGHT, NATIVE_BUILDER, cell, effect, candidate, unit, predecessor, observe, target_expected
        )
        return
    if scenario in PERSISTENT_RETAINED_SCENARIOS:
        target["objects" if kubernetes else "configuration"] = False
        explicit = scenario == "retire-explicit-persistent-target"
        if explicit:
            settings["aos"]["activation"] = {"retire": [effect]}
        expected = {"exists": False, "owners": []} if explicit else target_expected
        candidate = write_reference_worktree(
            worktree_path(unit, "retained"), settings, extra_module=OBSERVER_HOST_MODULE
        )
        run_retained_flight(
            NATIVE_FLIGHT, NATIVE_BUILDER, cell, effect, candidate, unit, predecessor, observe, expected
        )
        return

    if cell["action"] == "remove":
        target["objects" if kubernetes else "configuration"] = False
        settings["aos"]["activation"] = {"retire": [effect]}
        expected = {"exists": False, "owners": []}
    else:
        prior = write_reference_worktree(
            worktree_path(unit, "predecessor"),
            extra_module=OBSERVER_HOST_MODULE + " imports = [ " + NATIVE_KUBERNETES_PREDECESSOR_SOURCE + " ];",
        )
        apply_reference(prior, unit + "-predecessor")
        baseline = observe()["selected"]
        if baseline == target_expected:
            raise RuntimeError("native update predecessor did not change the physical selected target")
        expected = target_expected

    candidate = write_reference_worktree(
        worktree_path(unit, "candidate"), settings, extra_module=OBSERVER_HOST_MODULE
    )
    flight = NATIVE_FLIGHT.NativeFlight(
        cell, effect, candidate, unit, predecessor if cell["action"] == "remove" else None
    )

    if scenario == "block-dependent-effect":
        marker = ("kubernetes" if kubernetes else "configuration") + ("-child" if cell["action"] == "apply" else "-parent")
        dependent_effect = select_unique_effect(
            predecessor,
            lambda node: node["identity"][-3:] == ["nativeDependencyBarrier", "ensure", marker],
            "Kubernetes fixture lacks its actual action-ordered dependency marker",
        )
        foreign_marker = "/var/lib/aos/native-dependency-barrier/foreign-" + slug
        runtime.succeed(
            f"{COREUTILS}/printf '%s' 'independent foreign marker' > {shlex.quote(foreign_marker)}; "
            f"{COREUTILS}/chmod 0600 {shlex.quote(foreign_marker)}"
        )
        dependent_request = {
            "domain": "nativeDependencyBarrier",
            "selected": "/var/lib/aos/native-dependency-barrier/" + marker,
            "foreign": foreign_marker,
        }
        # Apply binds the already authenticated original target graph; removal
        # retains that same predecessor while its desired graph retires it.
        flight = NATIVE_FLIGHT.NativeFlight(cell, effect, candidate, unit, predecessor)
        run_dependency_barrier(
            NATIVE_FLIGHT,
            NATIVE_BUILDER,
            flight,
            observe,
            expected,
            dependent_effect,
            lambda: observe_guest(dependent_request),
        )
    elif scenario == "expire-invocation-deadline":
        # The barrier holds the real backend's captured response after its
        # physical mutation, exercising the manager's actual invocation budget.
        run_pending_flight(
            NATIVE_FLIGHT, NATIVE_BUILDER, flight, observe, expected, arm_response=True
        )
    elif scenario == "cancel-pending-invocation":
        run_pending_flight(
            NATIVE_FLIGHT, NATIVE_BUILDER, flight, observe, baseline, arm_response=False
        )
    elif scenario in REJECTION_SCENARIOS:
        # This injection proves pending intent after a manager failure. It does
        # not infer that an attempt callback proves a backend invocation ran.
        expected = dict(expected if scenario == "reject-uncertain-recovery" and cell["action"] == "apply" else baseline)
        if kubernetes:
            expected["owners"] = [FOREIGN_OWNER]

            def inject():
                runtime.succeed(
                    f"{KUBECTL} --kubeconfig {KUBECONFIG} --namespace default "
                    f"annotate configmap {SELECTED_OBJECT} "
                    f"aos.andyl.com/object-set-owner={FOREIGN_OWNER} --overwrite"
                )
        else:
            expected["digest"] = "sha256:" + hashlib.sha256(b"foreign-selected-drift\n").hexdigest()
            expected["claimMatches"] = False

            def inject():
                runtime.succeed(f"{COREUTILS}/printf 'foreign-selected-drift\\n' > {SELECTED_CONFIGURATION}")
        NATIVE_FLIGHT.run_rejection(
            flight,
            NATIVE_BUILDER,
            observe,
            expected,
            inject,
            interruption_boundary="dispatch-started" if cell["action"] == "remove" else "dispatch-returned",
        )
    else:
        NATIVE_FLIGHT.run(flight, NATIVE_BUILDER, observe, expected)
        runtime.succeed(f"{KUBECTL} --kubeconfig {KUBECONFIG} get --raw=/readyz")
