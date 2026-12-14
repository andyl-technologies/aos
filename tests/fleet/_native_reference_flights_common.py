"""Shared helpers for native reference domain flight runners."""

import base64
import hashlib
import json
import shlex

REJECTION_SCENARIOS = frozenset({
    "fail-manager-after-dispatch-attempt",
    "reject-uncertain-recovery",
    "reject-foreign-resource-mutation",
})
PENDING_SCENARIOS = frozenset({
    "cancel-pending-invocation",
    "expire-invocation-deadline",
})
PERSISTENT_RETAINED_SCENARIOS = frozenset({
    "retain-persistent-orphan",
    "retire-explicit-persistent-target",
})
RETAINED_SCENARIOS = frozenset({"activate-retained-target"}) | PERSISTENT_RETAINED_SCENARIOS
INTERRUPTION_SCENARIOS = (
    frozenset({
        "interrupt-after-durable-intent",
        "lose-external-result",
        "interrupt-after-durable-outcome",
        "block-dependent-effect",
    })
    | REJECTION_SCENARIOS
)
ALL_FLIGHT_SCENARIOS = INTERRUPTION_SCENARIOS | PENDING_SCENARIOS | RETAINED_SCENARIOS
WORKTREE_ROOT = "/var/lib/aos/native-worktrees"


def cell_slug(cell):
    """Returns a deterministic 20-hex identifier derived from a matrix cell ID."""
    return hashlib.sha256(cell["id"].encode()).hexdigest()[:20]


def worktree_path(unit, suffix):
    """Returns the canonical worktree path for a flight unit and phase suffix."""
    return f"{WORKTREE_ROOT}/{unit}-{suffix}"


def content_digest(value):
    """Returns the canonical sha256 digest of a JSON-serializable payload."""
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def supports_common_action(cell, scenarios):
    """Validates common action and retained-scenario applicability rules."""
    action = cell["action"]
    scenario = cell["scenario"]["id"]
    if action not in {"apply", "remove"} or scenario not in scenarios:
        return False
    if scenario == "activate-retained-target" and action != "apply":
        return False
    if scenario in PERSISTENT_RETAINED_SCENARIOS and action != "remove":
        return False
    return True


def run_guest_oracle(runtime, python, oracle_source, label, request):
    """Executes a source-backed oracle inside the resource-owning guest."""
    encoded = base64.b64encode(oracle_source.encode()).decode()
    launcher = (
        "import base64;exec(compile(base64.b64decode("
        + repr(encoded)
        + "),"
        + repr(label)
        + ",'exec'))"
    )
    return json.loads(
        runtime.succeed(
            f"{python} -c {shlex.quote(launcher)} {shlex.quote(json.dumps(request))}"
        )
    )


def select_unique_effect(graph, predicate, error_message):
    """Selects the unique graph effect matching predicate, failing closed otherwise."""
    matches = [effect for effect, node in graph["nodes"].items() if predicate(node)]
    if len(matches) != 1:
        raise RuntimeError(error_message)
    return matches[0]


def run_with_armed_response(native_flight, action, runner):
    """Runs a flight step while holding one real backend response, then captures it."""
    captured = []

    def arm():
        captured.append(native_flight.arm_handler_response(action))

    runner(arm)
    if captured:
        native_flight.captured_handler_response(captured[0])


def run_retained_flight(
    native_flight,
    native_builder,
    cell,
    effect,
    candidate,
    unit,
    predecessor,
    observe,
    expected,
):
    """Constructs a retained-transition flight and dispatches it."""
    flight = native_flight.NativeFlight(cell, effect, candidate, unit, predecessor)
    native_flight.run_retained_transition(flight, native_builder, observe, expected)


def run_dependency_barrier(
    native_flight,
    native_builder,
    flight,
    observe,
    expected,
    dependent_effect,
    observe_dependent,
):
    """Runs a dependency-blocking flight with an armed backend response."""
    run_with_armed_response(
        native_flight,
        flight.cell["action"],
        lambda arm: native_flight.run_dependency_block(
            flight,
            native_builder,
            observe,
            expected,
            dependent_effect,
            observe_dependent,
            arm,
        ),
    )


def run_pending_flight(
    native_flight,
    native_builder,
    flight,
    observe,
    expected,
    *,
    arm_response=False,
):
    """Runs a pending-control flight, optionally holding the backend response."""
    if arm_response:
        run_with_armed_response(
            native_flight,
            flight.cell["action"],
            lambda arm: native_flight.run_pending_control(
                flight, native_builder, observe, expected, prepare_block=arm
            ),
        )
    else:
        native_flight.run_pending_control(
            flight, native_builder, observe, expected, prepare_block=None
        )
