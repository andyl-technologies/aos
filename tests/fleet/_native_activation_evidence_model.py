"""Data model, canonical digesting, and journal/oracle validators for native evidence.

Shared by ``native-activation-evidence.py`` to separate value objects and
low-level frame/oracle invariants from ``NativeEvidence`` qualification policy.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any


SCENARIO_BOUNDARIES = {
    "interrupt-after-durable-intent": "intent-durable",
    "lose-external-result": "dispatch-returned",
    "interrupt-after-durable-outcome": "outcome-durable",
}
IDENTITY_FIELDS = ("transaction", "effect", "revision", "action", "journal_sequence")


def canonical(value: Any) -> bytes:
    """Encodes retained evidence without changing Unicode or integer values."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()


def digest(value: Any) -> str:
    """Identifies exact canonical evidence bytes without asserting authority."""
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def event_identity(event: dict[str, Any]) -> tuple[Any, ...]:
    """Selects the native durable intent identity across recovery observations."""
    if event.get("schema") != "aos.activation.boundary":
        raise ValueError("unsupported native boundary schema")
    if set(event) != {"schema", "boundary", *IDENTITY_FIELDS}:
        raise ValueError("unexpected native boundary fields")
    if event["action"] not in {"apply", "remove"}:
        raise ValueError("invalid native mutation action")
    sequence = event["journal_sequence"]
    if type(sequence) is not int or sequence < 1:
        raise ValueError("invalid durable intent sequence")
    if any(not isinstance(event[field], str) or not event[field] for field in IDENTITY_FIELDS[:3]):
        raise ValueError("missing native invocation identity")
    return tuple(event[field] for field in IDENTITY_FIELDS)


def checked_inspection(view: dict[str, Any]) -> None:
    """Requires the explicit native checked-reader provenance marker."""
    if view.get("schema") != "aos.activation.inspection":
        raise ValueError("expected checked native journal inspection")
    if view.get("incompleteTailBytes") != 0:
        raise ValueError("qualification requires a complete native journal prefix")
    sequences = [record["sequence"] for record in view["records"]]
    if sequences != list(range(1, len(sequences) + 1)):
        raise ValueError("native inspection records do not form an exact one-based prefix")


def dispatch_matches(record: dict[str, Any], event: dict[str, Any]) -> bool:
    """Matches a checked journal projection to an exact boundary identity."""
    dispatch = record.get("dispatch")
    return bool(dispatch) and record.get("transaction") == event["transaction"] and dispatch == {
        "effect": event["effect"],
        "revision": event["revision"],
        "action": event["action"],
        "journalSequence": event["journal_sequence"],
    }


def validate_owner_inventory(reading: dict[str, Any], *, structure_error: str, owner_error: str, multi_owner_error: str | None = None) -> None:
    """Checks separate selected/foreign readings and a bounded sorted owner list."""
    if set(reading) != {"selected", "foreign"}:
        raise ValueError(structure_error)
    owners = reading["selected"].get("owners")
    if (
        not isinstance(owners, list)
        or any(not isinstance(owner, str) or not owner or len(owner.encode()) > 256 for owner in owners)
        or owners != sorted(set(owners))
    ):
        raise ValueError(owner_error)
    if len(owners) > 1:
        raise ValueError(multi_owner_error or owner_error)


def validate_effect_node(
    node: dict[str, Any], cell: dict[str, Any], adapter: dict[str, Any], error_message: str
) -> None:
    """Checks that an effect node matches the matrix operation and retained handler."""
    if (
        node["identity"][-3:-1] != [cell["operation"]["ability"], cell["operation"]["name"]]
        or node["handler"] != adapter["handler"]
    ):
        raise ValueError(error_message)


def validate_manager_receipt(
    receipt: dict[str, Any], *, expected_success: bool, error_message: str
) -> None:
    """Checks a systemd unit exit receipt for either failed or successful manager execution."""
    if set(receipt) != {"unit", "result", "execMainCode", "execMainStatus"} or not receipt["unit"]:
        raise ValueError(error_message)
    if expected_success:
        if receipt["result"] != "success" or receipt["execMainCode"] != 1 or receipt["execMainStatus"] != 0:
            raise ValueError(error_message)
    else:
        if (
            receipt["result"] not in {"exit-code", "signal", "timeout"}
            or type(receipt["execMainCode"]) is not int
            or type(receipt["execMainStatus"]) is not int
        ):
            raise ValueError(error_message)


def validate_pending_control_receipt(
    scenario: str, control: dict[str, Any], graph: dict[str, Any], effect_id: str
) -> None:
    """Checks signal-cancellation or invocation-deadline control receipts."""
    if scenario == "cancel-pending-invocation":
        if (
            set(control) != {"kind", "signal", "processId", "executable"}
            or control["kind"] != "signal-cancellation"
            or control["signal"] != "SIGTERM"
        ):
            raise ValueError("pending cancellation lacks its exact requested process signal")
        if (
            type(control["processId"]) is not int
            or not 0 < control["processId"] < 2**31
            or not isinstance(control["executable"], str)
            or not control["executable"].startswith("/nix/store/")
            or len(control["executable"]) > 4096
        ):
            raise ValueError("pending cancellation did not identify its live native manager")
    elif scenario == "expire-invocation-deadline":
        node = graph["nodes"][effect_id]
        if set(control) != {"kind", "timeoutMillis", "elapsedMillis"} or control["kind"] != "invocation-deadline":
            raise ValueError("deadline lacks its bounded elapsed invocation receipt")
        timeout = node["timeout_ms"]
        if (
            type(control["timeoutMillis"]) is not int
            or control["timeoutMillis"] != timeout
            or type(control["elapsedMillis"]) is not int
            or not timeout <= control["elapsedMillis"] <= timeout + 300000
        ):
            raise ValueError("deadline differs from the admitted native effect limit")
    else:
        raise ValueError("pending control does not cover the selected native scenario")


def node_requires(nodes: dict[str, Any], node: str, prerequisite: str) -> bool:
    """Returns whether ``node`` transitively depends on ``prerequisite`` in ``nodes``."""
    visited: set[str] = set()

    def walk(current: str) -> bool:
        if current in visited:
            return False
        visited.add(current)
        dependencies = nodes[current]["dependencies"]
        return prerequisite in dependencies or any(walk(child) for child in dependencies)

    return walk(node)


def build_operation_subject(
    cell_id: str,
    transaction: str,
    resolved_revision: str,
    action: str,
    journal_sequence: int,
    effect_id: str,
    node: dict[str, Any],
    graph: dict[str, Any],
) -> dict[str, Any]:
    """Constructs the canonical qualification subject record for an operation cell."""
    return {
        "schema": "aos.qualification.native-operation-subject",
        "cell": cell_id,
        "transaction": transaction,
        "resolvedRevision": resolved_revision,
        "action": action,
        "journalSequence": journal_sequence,
        "effect": {
            "id": effect_id,
            **{key: node[key] for key in ("identity", "revision", "handler", "lifetime", "dependencies")},
        },
        "selectedGraphDigest": digest(graph),
    }


@dataclass(frozen=True)
class NativeObservation:
    """Retains independently collected desired, durable, and substrate facts."""

    graph: dict[str, Any]
    held: dict[str, Any]
    before: dict[str, Any]
    after: dict[str, Any]
    boundaries: list[dict[str, Any]]
    baseline: dict[str, Any]
    unsettled: dict[str, Any]
    settled: dict[str, Any]
    expected: Any


@dataclass(frozen=True)
class NativeRejection:
    """Retains an exact pending intent, failed manager, and live isolation facts."""

    graph: dict[str, Any]
    held: dict[str, Any]
    before: dict[str, Any]
    after: dict[str, Any]
    boundaries: list[dict[str, Any]]
    baseline: dict[str, Any]
    settled: dict[str, Any]
    expected: Any
    failure_receipt: dict[str, Any]


@dataclass(frozen=True)
class NativePendingControl(NativeRejection):
    """Retains requested cancellation or an elapsed native invocation deadline."""

    control_receipt: dict[str, Any]


@dataclass(frozen=True)
class NativeDependencyBlock(NativeRejection):
    """Separates actual failed prerequisite state from an independent blocked marker."""

    dependent: str
    dependent_baseline: dict[str, Any]
    dependent_settled: dict[str, Any]


@dataclass(frozen=True)
class NativeRetainedTransition:
    """Separates a desired source transition from its original retained invocation."""

    graph: dict[str, Any]
    desired_before: dict[str, Any]
    desired_after: dict[str, Any]
    effect: str
    before: dict[str, Any]
    after: dict[str, Any]
    baseline: dict[str, Any]
    settled: dict[str, Any]
    expected: Any
    activation_receipt: dict[str, Any]
