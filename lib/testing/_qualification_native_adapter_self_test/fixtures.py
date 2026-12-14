"""Shared fixtures, loaders, and base test case for native adapter cohort self-tests."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path
from types import ModuleType
from typing import Callable


COHORT: ModuleType | None = None
canonical: Callable[[object], bytes] | None = None
sha256: Callable[[object], str] | None = None
_PRODUCER_PATH: Path | None = None

DEFAULT_POSTCONDITIONS = (
    ("durable-attempt-state-classified", "journal-timeline"),
    ("at-most-one-resource-owner", "ownership-inventory"),
    ("foreign-resources-unchanged", "foreign-resource-snapshot"),
    ("dependent-effects-not-executed", "dependency-barrier"),
)


def configure_from_argv(argv: list[str]) -> None:
    """Loads the target cohort validator and evidence helpers from CLI arguments."""
    global COHORT, canonical, sha256, _PRODUCER_PATH

    here = Path(__file__).resolve()
    default_cohort = here.parents[1] / "qualification-native-adapter-cohort.py"
    cohort_path = Path(argv[1]).resolve() if len(argv) > 1 else default_cohort

    if len(argv) > 2:
        _PRODUCER_PATH = Path(argv[2]).resolve()
    elif len(here.parents) > 3:
        _PRODUCER_PATH = here.parents[3] / "tests/fleet/native-activation-evidence.py"
    else:
        _PRODUCER_PATH = None

    cohort_dir = str(cohort_path.parent)
    if cohort_dir not in sys.path:
        sys.path.insert(0, cohort_dir)

    if len(here.parents) > 3:
        providers_dir = here.parents[3] / "qualification/providers"
        if providers_dir.is_dir() and str(providers_dir) not in sys.path:
            sys.path.insert(0, str(providers_dir))

    spec = importlib.util.spec_from_file_location("native_cohort", cohort_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load native cohort validator")
    cohort_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cohort_module)

    from native_adapter_evidence_common import canonical as canonical_fn, sha256 as sha256_fn

    COHORT = cohort_module
    canonical = canonical_fn
    sha256 = sha256_fn


def cohort_module() -> ModuleType:
    """Returns the loaded native cohort validator module."""
    if COHORT is None:
        raise RuntimeError("cohort validator not configured; call configure_from_argv first")
    return COHORT


def canonical_bytes(value: object) -> bytes:
    """Serializes a value to canonical JSON bytes using the shared helper."""
    if canonical is None:
        raise RuntimeError("canonical helper not configured; call configure_from_argv first")
    return canonical(value)


def digest_sha256(value: object) -> str:
    """Computes the canonical SHA-256 digest using the shared helper."""
    if sha256 is None:
        raise RuntimeError("sha256 helper not configured; call configure_from_argv first")
    return sha256(value)


def fleet_producer() -> ModuleType:
    """Loads the fleet-side native activation evidence producer module."""
    if _PRODUCER_PATH is None:
        raise RuntimeError("native fleet evidence producer path not configured")
    specification = importlib.util.spec_from_file_location("native_fleet_producer", _PRODUCER_PATH)
    if specification is None or specification.loader is None:
        raise RuntimeError("cannot load native fleet evidence producer")
    producer = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = producer
    specification.loader.exec_module(producer)
    return producer


def make_cell(
    cell_id: str,
    operation: dict[str, object],
    *,
    adapter: str = "files",
    action: str = "apply",
    scenario_family: str = "durability-recovery",
    scenario_id: str = "lose-external-result",
    boundary: str = "after-external-return",
    failure: str = "lost-result",
    disposition: str = "reconciled-completed",
) -> dict[str, object]:
    """Builds a closed matrix cell fixture with default durability postconditions."""
    return {
        "id": cell_id,
        "adapter": adapter,
        "operation": operation,
        "action": action,
        "applicability": {
            "required_actions": [],
            "required_resource_lifetimes": [],
            "requires_state_format": False,
        },
        "scenario": {"family": scenario_family, "id": scenario_id},
        "boundary": boundary,
        "failure": failure,
        "candidate": "same",
        "predecessor": "same",
        "disposition": {"kind": "exact", "value": disposition},
        "postconditions": [name for name, _ in DEFAULT_POSTCONDITIONS],
        "postcondition_kinds": dict(DEFAULT_POSTCONDITIONS),
    }


def make_record(
    sequence: int,
    event: str,
    *,
    transaction: str = "candidate",
    dispatch: dict[str, object] | None = None,
) -> dict[str, object]:
    """Builds one checked journal frame record."""
    return {
        "sequence": sequence,
        "event": event,
        "transaction": transaction,
        "dispatch": dispatch,
    }


def make_inspection(
    *,
    transaction: str | None,
    pending: dict[str, object] | None,
    completed: dict[str, object] | None,
    desired: dict[str, object] | None,
    records: list[dict[str, object]],
    restoration: dict[str, object] | None = None,
    retained_outputs: dict[str, object] | None = None,
    retired_effects: list[str] | None = None,
) -> dict[str, object]:
    """Builds a checked native activation inspection snapshot."""
    return {
        "schema": "aos.activation.inspection",
        "incompleteTailBytes": 0,
        "transaction": transaction,
        "pending": pending,
        "restoration": restoration,
        "completed": completed,
        "desired": desired,
        "retainedOutputs": {} if retained_outputs is None else retained_outputs,
        "retiredEffects": [] if retired_effects is None else retired_effects,
        "records": records,
    }


def make_reading(selected: dict[str, object], foreign_digest: str = "unchanged") -> dict[str, object]:
    """Builds one independent selected/foreign substrate observation."""
    return {"selected": copy.deepcopy(selected), "foreign": {"digest": foreign_digest}}


class NativeCohortTestBase(unittest.TestCase):
    """Shared matrix, flight, and scenario builders for native cohort tests."""

    def setUp(self):
        self.cell_id = "files/filesystem/entry/apply/durability-recovery/lose-external-result"
        handler = {
            "kind": "process",
            "artifact": "/nix/store/exact-handler",
            "executable": "/nix/store/exact-handler/bin/handler",
        }
        effect = {
            "id": "owned",
            "identity": ["filesystem", "entry", "owned"],
            "revision": "graph-revision",
            "lifetime": "instance",
            "dependencies": [],
        }
        operation = {"ability": "filesystem", "name": "entry"}
        self.cell = make_cell(self.cell_id, operation)
        adapter = {"adapter": "files", "operation": operation, "handler": handler, "effects": [effect]}
        self.matrix = {
            "schema": "aos.qualification.native-operation-matrix-spec",
            "required_operations": [operation],
            "cells": [self.cell],
            "surface": {"adapters": [adapter]},
            "applicability": {
                "schema": "aos.qualification.native-operation-matrix-applicability",
                "applicable_cell_ids": [self.cell_id],
                "inapplicable_cells": [],
            },
        }
        node = {key: value for key, value in effect.items() if key != "id"} | {"handler": handler}
        graph = {"schema": "aos.activation.graph", "nodes": {"owned": node}, "order": ["owned"]}
        dispatch = {
            "effect": "owned",
            "revision": "resolved-revision",
            "action": "apply",
            "journalSequence": 2,
        }
        before_records = [
            make_record(1, "begin"),
            make_record(2, "started", dispatch=dispatch),
        ]
        before = make_inspection(
            transaction="candidate",
            pending=dispatch,
            completed=None,
            desired=graph,
            records=before_records,
        )
        after = make_inspection(
            transaction=None,
            pending=None,
            completed={"transaction": "candidate", "content": "checked-content"},
            desired=None,
            records=[
                *before_records,
                make_record(3, "finished", dispatch=dispatch),
                make_record(4, "commit"),
            ],
        )
        self.subject = {
            "schema": "aos.qualification.native-operation-subject",
            "cell": self.cell_id,
            "transaction": "candidate",
            "resolvedRevision": "resolved-revision",
            "action": "apply",
            "journalSequence": 2,
            "effect": effect | {"handler": handler},
            "selectedGraphDigest": digest_sha256(graph),
        }
        event = {
            "schema": "aos.activation.boundary",
            "transaction": "candidate",
            "effect": "owned",
            "revision": "resolved-revision",
            "action": "apply",
            "journal_sequence": 2,
        }
        selected = {"exists": True, "owners": ["native-handler:owned"]}
        self.flight = {
            "schema": "aos.qualification.native-operation-flight",
            "subject": self.subject,
            "selectedGraph": graph,
            "journalBefore": before,
            "journalAfter": after,
            "boundaries": [
                {**event, "boundary": phase}
                for phase in ("dispatch-returned", "observation-started", "observation-returned")
            ],
            "baseline": make_reading({"exists": False, "owners": []}),
            "unsettled": make_reading(selected),
            "settled": make_reading(selected),
            "expectedSelected": copy.deepcopy(selected),
        }

    def run_cohort(self, evidence=None):
        cohort = cohort_module()
        package_subject = {
            "schema": cohort.QUALIFICATION_SUBJECT_SCHEMA,
            "matrixSpecDigest": digest_sha256(self.matrix),
            "operations": self.matrix["surface"]["adapters"],
        }
        return cohort.build_cells(
            self.matrix,
            {
                self.cell_id: {
                    "disposition": "checked",
                    "evidenceDigest": digest_sha256(self.flight),
                },
            },
            [self.cell_id],
            {
                self.cell_id: self.subject,
            },
            {
                self.cell_id: canonical_bytes(self.flight) if evidence is None else evidence,
            },
            "sha256:" + "a" * 64,
            "sha256:" + "b" * 64,
            qualification_subject=package_subject,
        )

    def rejection(self, scenario="reject-uncertain-recovery"):
        self.cell_id = "/".join(self.cell_id.split("/")[:-1] + [scenario])
        self.cell["id"] = self.cell_id
        self.cell["scenario"]["id"] = scenario
        self.cell["disposition"] = {"kind": "exact", "value": "pending-intent-retained"}
        self.matrix["applicability"]["applicable_cell_ids"] = [self.cell_id]
        self.subject["cell"] = self.cell_id
        self.flight["schema"] = "aos.qualification.native-operation-rejection"
        self.flight["journalAfter"] = copy.deepcopy(self.flight["journalBefore"])
        self.flight.pop("unsettled")
        event = self.flight["boundaries"][0]
        self.flight["boundaries"] = [
            event | {"boundary": phase}
            for phase in (
                "intent-durable",
                "dispatch-started",
                "observation-started",
                "observation-returned",
            )
        ]
        self.flight["failureReceipt"] = {
            "unit": "native-rejection.service",
            "result": "exit-code",
            "execMainCode": 1,
            "execMainStatus": 1,
        }
        self.flight["dispatchInventory"] = {"dispatchAttemptCount": 1}

    def foreign_rejection(self):
        self.rejection("reject-foreign-resource-mutation")
        self.cell["disposition"] = {"kind": "exact", "value": "foreign-mutation-rejected"}
        self.flight["baseline"] = copy.deepcopy(self.flight["settled"])
        self.cell["postconditions"].append("foreign-attempt-rejected-before-mutation")
        self.cell["postcondition_kinds"]["foreign-attempt-rejected-before-mutation"] = (
            "foreign-resource-snapshot"
        )

    def dependency_rejection(self, action="apply"):
        self.rejection("block-dependent-effect")
        self.flight["schema"] = "aos.qualification.native-operation-dependency-block"
        self.cell["disposition"] = {"kind": "exact", "value": "dependent-effect-blocked"}
        self.cell["action"] = action
        self.subject["action"] = action
        graph = self.flight["selectedGraph"]
        blocked = copy.deepcopy(graph["nodes"]["owned"])
        blocked["identity"] = ["filesystem", "entry", "blocked"]
        blocked["dependencies"] = ["owned"] if action == "apply" else []
        graph["nodes"]["blocked"] = blocked
        graph["order"] = ["owned", "blocked"] if action == "apply" else ["blocked", "owned"]
        if action == "remove":
            graph["nodes"]["owned"]["dependencies"] = ["blocked"]
            self.subject["effect"]["dependencies"] = ["blocked"]
            self.matrix["surface"]["adapters"][0]["effects"][0]["dependencies"] = ["blocked"]
        self.subject["selectedGraphDigest"] = digest_sha256(graph)
        for phase in ("journalBefore", "journalAfter"):
            self.flight[phase]["pending"]["action"] = action
            self.flight[phase]["records"][1]["dispatch"]["action"] = action
            self.flight[phase]["desired"] = copy.deepcopy(graph)
        for event in self.flight["boundaries"]:
            event["action"] = action
        reading = {
            "selected": {
                "exists": action == "remove",
                "owners": ["marker:blocked"] if action == "remove" else [],
            },
            "foreign": {"digest": "independent"},
        }
        self.flight["dependencyBarrier"] = {
            "effect": "blocked",
            "baseline": reading,
            "settled": copy.deepcopy(reading),
        }
        self.cell["postconditions"].append("prerequisite-failure-recorded")
        self.cell["postcondition_kinds"]["prerequisite-failure-recorded"] = "dependency-barrier"

    def read_only_account_precondition(self):
        self.foreign_rejection()
        precondition = {
            "kind": "read-only-account-database",
            "path": "/etc/group",
            "mountId": 123,
            "device": "0:42",
            "root": "/etc/group",
            "mountPoint": "/etc/group",
            "options": ["ro", "relatime"],
            "filesystem": "ext4",
            "source": "/dev/test",
            "superOptions": ["rw"],
            "contentSha256": "sha256:" + "d" * 64,
        }
        for phase in ("baseline", "settled"):
            self.flight[phase]["selected"]["precondition"] = copy.deepcopy(precondition)
        self.flight["expectedSelected"] = copy.deepcopy(self.flight["settled"]["selected"])

    def pending_control(self, scenario):
        self.rejection(scenario)
        self.flight["schema"] = "aos.qualification.native-operation-pending-control"
        phases = ["intent-durable"]
        if scenario == "cancel-pending-invocation":
            disposition = "cancelled-retains-pending-intent"
            control = {
                "kind": "signal-cancellation",
                "signal": "SIGTERM",
                "processId": 123,
                "executable": "/nix/store/exact-manager/bin/apm",
            }
        else:
            disposition = "deadline-exceeded-retains-ownership"
            control = {
                "kind": "invocation-deadline",
                "timeoutMillis": 2000,
                "elapsedMillis": 2100,
            }
            phases.append("dispatch-started")
            self.flight["selectedGraph"]["nodes"]["owned"]["timeout_ms"] = 2000
            self.flight["journalBefore"]["desired"] = copy.deepcopy(self.flight["selectedGraph"])
            self.flight["journalAfter"] = copy.deepcopy(self.flight["journalBefore"])
            self.subject["selectedGraphDigest"] = digest_sha256(self.flight["selectedGraph"])
        event = self.flight["boundaries"][0]
        self.flight["boundaries"] = [event | {"boundary": phase} for phase in phases]
        self.flight["dispatchInventory"] = {"dispatchAttemptCount": len(phases) - 1}
        self.flight["controlReceipt"] = control
        self.cell["disposition"] = {"kind": "exact", "value": disposition}

    def retained_transition(self, scenario):
        self.cell_id = (
            "files/filesystem/entry/"
            + ("apply" if scenario == "activate-retained-target" else "remove")
            + "/retained-state/"
            + scenario
        )
        action = self.cell_id.split("/")[3]
        dispositions = {
            "activate-retained-target": "retained-target-activated",
            "retain-persistent-orphan": "persistent-resource-retained",
            "retire-explicit-persistent-target": "persistent-resource-retired",
        }
        self.cell.update(
            id=self.cell_id,
            action=action,
            scenario={"family": "retained-state", "id": scenario},
            disposition={"kind": "exact", "value": dispositions[scenario]},
        )
        self.matrix["applicability"]["applicable_cell_ids"] = [self.cell_id]
        graph = copy.deepcopy(self.flight["selectedGraph"])
        graph["nodes"]["owned"]["lifetime"] = "persistent"
        self.matrix["surface"]["adapters"][0]["effects"][0]["lifetime"] = "persistent"
        before = copy.deepcopy(self.flight["journalAfter"])
        before["retainedOutputs"] = {"owned": {"path": "/run/owned"}}
        after = copy.deepcopy(before)
        desired_after = graph
        if action == "remove":
            desired_after = {"schema": "aos.activation.graph", "nodes": {}, "order": []}
            after["records"].append(
                {"sequence": 5, "event": "begin", "transaction": "transition", "dispatch": None}
            )
            if scenario == "retire-explicit-persistent-target":
                dispatch = {
                    "effect": "owned",
                    "revision": "remove-revision",
                    "action": "remove",
                    "journalSequence": 6,
                }
                after["records"].extend([
                    {"sequence": 6, "event": "started", "transaction": "transition", "dispatch": dispatch},
                    {"sequence": 7, "event": "finished", "transaction": "transition", "dispatch": dispatch},
                ])
                after["retainedOutputs"] = {}
                after["retiredEffects"] = ["owned"]
            after["records"].append(
                {
                    "sequence": len(after["records"]) + 1,
                    "event": "commit",
                    "transaction": "transition",
                    "dispatch": None,
                }
            )
            after["completed"] = {"transaction": "transition", "content": "committed-target"}
        baseline = self.flight["settled"]
        settled = copy.deepcopy(baseline)
        if scenario == "retire-explicit-persistent-target":
            settled["selected"] = {"exists": False, "owners": []}
        producer = fleet_producer()
        observation = producer.NativeRetainedTransition(
            graph,
            graph,
            desired_after,
            "owned",
            before,
            after,
            baseline,
            settled,
            settled["selected"],
            {"unit": "native-retained.service", "result": "success", "execMainCode": 1, "execMainStatus": 0},
        )
        builder = producer.NativeEvidence(self.matrix, [self.cell_id])
        builder.retain_transition(self.cell_id, observation)
        subjects, evidence, _ = builder.finish()
        self.subject = subjects[self.cell_id]
        self.flight = json.loads(evidence[self.cell_id])
        return evidence[self.cell_id]

    def cohort_population(self):
        cohort = cohort_module()
        selected = {
            "role": "scenario",
            "locator": "/nix/store/fixture-bundle",
            "scenario_sources": ["/nix/store/fixture-source/module.nix"],
        }
        spec = {
            "schema": "aos.qualification.native-operation-spec",
            "required_operations": self.matrix["required_operations"],
            "cohorts": [
                {
                    "id": name,
                    "matrix_spec": copy.deepcopy(self.matrix),
                    "selected_evaluation": selected | {"locator": "/nix/store/" + name + "-bundle"},
                    "adoption_evaluation": selected
                    | {
                        "locator": "/nix/store/" + name + "-baseline",
                        "scenario_sources": ["/nix/store/fixture-source/inactive.nix"],
                    },
                }
                for name in ("first", "second")
            ],
        }
        execution = {
            "submissions": {
                self.cell_id: {
                    "disposition": "checked",
                    "evidenceDigest": digest_sha256(self.flight),
                }
            },
            "subjects": {self.cell_id: self.subject},
            "evidence": {self.cell_id: canonical_bytes(self.flight)},
            "qualification_subject": {
                "schema": cohort.QUALIFICATION_SUBJECT_SCHEMA,
                "matrixSpecDigest": digest_sha256(self.matrix),
                "operations": self.matrix["surface"]["adapters"],
            },
            "candidate_digest": "sha256:" + "c" * 64,
            "adoption_digest": "sha256:" + "d" * 64,
        }
        return spec, {name: copy.deepcopy(execution) for name in ("first", "second")}
