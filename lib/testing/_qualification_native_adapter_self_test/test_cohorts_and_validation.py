"""Tests closed cohort custody, replay/tamper rejection, and fleet producer compatibility."""

from __future__ import annotations

import copy
import json

from .fixtures import (
    NativeCohortTestBase,
    canonical_bytes,
    cohort_module,
    digest_sha256,
    fleet_producer,
)


class NativeCohortsAndValidationTests(NativeCohortTestBase):
    """Covers closed cohort assembly, custody commitments, and fail-closed evidence validation."""

    def test_identical_cell_ids_keep_separate_closed_cohort_contexts(self):
        cohort = cohort_module()
        spec, executions = self.cohort_population()
        observations, count = cohort.build_cohorts(
            spec, executions, "sha256:" + "a" * 64, "sha256:" + "b" * 64
        )
        self.assertEqual(count, 8)
        self.assertEqual([observation["id"] for observation in observations], ["first", "second"])
        self.assertNotEqual(observations[0]["selected_evaluation"], observations[1]["selected_evaluation"])
        self.assertEqual(observations[0]["cells"][0]["id"], observations[1]["cells"][0]["id"])

    def test_adoption_custody_and_digest_cannot_be_omitted(self):
        cohort = cohort_module()
        spec, executions = self.cohort_population()
        del spec["cohorts"][0]["adoption_evaluation"]
        with self.assertRaisesRegex(RuntimeError, "declaration"):
            cohort.build_cohorts(spec, executions, "sha256:" + "a" * 64, "sha256:" + "b" * 64)
        spec, executions = self.cohort_population()
        del executions["first"]["adoption_digest"]
        with self.assertRaisesRegex(RuntimeError, "commitment"):
            cohort.build_cohorts(spec, executions, "sha256:" + "a" * 64, "sha256:" + "b" * 64)

    def test_future_target_and_adopted_baseline_keep_distinct_commitments(self):
        cohort = cohort_module()
        spec, executions = self.cohort_population()
        observations, _ = cohort.build_cohorts(
            spec, executions, "sha256:" + "a" * 64, "sha256:" + "b" * 64
        )
        first = observations[0]
        self.assertNotEqual(first["selected_evaluation"], first["adoption_evaluation"])
        self.assertNotEqual(first["candidate_digest"], first["adoption_digest"])
        self.assertEqual(first["adoption_evaluation"], spec["cohorts"][0]["adoption_evaluation"])

    def test_missing_execution_cannot_shrink_closed_cohort_population(self):
        cohort = cohort_module()
        spec, executions = self.cohort_population()
        del executions["second"]
        with self.assertRaisesRegex(RuntimeError, "complete authored cohort"):
            cohort.build_cohorts(spec, executions, "sha256:" + "a" * 64, "sha256:" + "b" * 64)

    def test_changed_cohort_spec_cannot_reuse_original_operation_subject(self):
        cohort = cohort_module()
        spec, executions = self.cohort_population()
        spec["cohorts"][1]["matrix_spec"]["cells"][0]["failure"] = "different-failure"
        with self.assertRaises(RuntimeError):
            cohort.build_cohorts(spec, executions, "sha256:" + "a" * 64, "sha256:" + "b" * 64)

    def test_noncanonical_flight_bytes_fail(self):
        with self.assertRaisesRegex(RuntimeError, "canonical"):
            self.run_cohort(json.dumps(self.flight).encode())

    def test_foreign_resource_change_fails(self):
        self.flight["settled"]["foreign"]["digest"] = "changed"
        with self.assertRaisesRegex(RuntimeError, "foreign resource"):
            self.run_cohort()

    def test_multiple_independent_owners_fail(self):
        self.flight["unsettled"]["selected"]["owners"].append("other-owner")
        with self.assertRaisesRegex(RuntimeError, "single-owner"):
            self.run_cohort()

    def test_live_target_mismatch_fails(self):
        self.flight["settled"]["selected"]["exists"] = False
        with self.assertRaisesRegex(RuntimeError, "expected target"):
            self.run_cohort()

    def test_wrong_recovery_revision_fails(self):
        self.flight["boundaries"][-1]["revision"] = "foreign-revision"
        with self.assertRaisesRegex(RuntimeError, "foreign intent"):
            self.run_cohort()

    def test_changed_journal_prefix_fails(self):
        self.flight["journalAfter"]["records"] = copy.deepcopy(self.flight["journalAfter"]["records"])
        self.flight["journalAfter"]["records"][0]["transaction"] = "foreign"
        with self.assertRaises(RuntimeError):
            self.run_cohort()

    def test_unknown_boundary_phase_fails(self):
        self.flight["boundaries"].append(self.flight["boundaries"][-1] | {"boundary": "grant-issued"})

        with self.assertRaisesRegex(RuntimeError, "unsupported phase"):
            self.run_cohort()

    def test_full_callback_prefix_keeps_the_selected_interruption(self):
        event = self.flight["boundaries"][0]
        self.flight["boundaries"][:0] = [
            event | {"boundary": "intent-durable"},
            event | {"boundary": "dispatch-started"},
        ]

        _, count = self.run_cohort()

        self.assertEqual(count, 4)

    def test_dispatch_return_before_attempt_fails(self):
        self.flight["boundaries"].append(self.flight["boundaries"][0] | {"boundary": "dispatch-started"})

        with self.assertRaisesRegex(RuntimeError, "returned before"):
            self.run_cohort()

    def test_torn_prefix_fails(self):
        self.flight["journalBefore"]["incompleteTailBytes"] = 1
        with self.assertRaisesRegex(RuntimeError, "complete journal"):
            self.run_cohort()

    def test_matrix_handler_swap_fails(self):
        self.matrix["surface"]["adapters"][0]["handler"] = {
            "kind": "process",
            "artifact": "foreign",
            "executable": "foreign",
        }
        with self.assertRaisesRegex(RuntimeError, "handler"):
            self.run_cohort()

    def test_subject_replay_under_another_cell_fails(self):
        self.subject["cell"] = "foreign-cell"
        with self.assertRaisesRegex(RuntimeError, "another matrix cell"):
            self.run_cohort()

    def test_legacy_provider_subject_fails(self):
        self.subject["schema"] = "aos.ability.provider-plan/v1"
        with self.assertRaisesRegex(RuntimeError, "unsupported native"):
            self.run_cohort()

    def test_cancellation_or_grant_claim_without_evidence_fails(self):
        self.cell["postconditions"].append("current-grants-reauthorized")
        self.cell["postcondition_kinds"]["current-grants-reauthorized"] = "authority-grants"
        with self.assertRaisesRegex(RuntimeError, "does not prove"):
            self.run_cohort()

    def test_unexecuted_cell_fails(self):
        self.matrix["applicability"]["applicable_cell_ids"].append("foreign-cell")
        with self.assertRaisesRegex(RuntimeError, "partition"):
            self.run_cohort()

    def test_durable_outcome_recovery_does_not_require_pending_observation(self):
        self.cell["scenario"]["id"] = "interrupt-after-durable-outcome"
        self.cell["boundary"] = "after-durable-outcome"
        self.flight["journalBefore"] = copy.deepcopy(self.flight["journalBefore"])
        self.flight["journalBefore"]["records"].append(copy.deepcopy(self.flight["journalAfter"]["records"][2]))
        self.flight["journalBefore"]["pending"] = None
        self.flight["boundaries"] = [self.flight["boundaries"][0] | {"boundary": "outcome-durable"}]
        cells, _ = self.run_cohort()
        self.assertTrue(cells[0]["postconditions"]["durable-attempt-state-classified"]["passed"])

    def test_removal_uses_retained_source_graph_separately_from_candidate(self):
        self.cell["action"] = "remove"
        self.subject["action"] = "remove"
        for phase in ("journalBefore", "journalAfter"):
            self.flight[phase] = copy.deepcopy(self.flight[phase])
            for record in self.flight[phase]["records"]:
                if record["dispatch"] is not None:
                    record["dispatch"]["action"] = "remove"
            if self.flight[phase]["pending"] is not None:
                self.flight[phase]["pending"]["action"] = "remove"
        self.flight["journalAfter"]["retiredEffects"] = ["owned"]
        self.flight["journalBefore"]["desired"] = {"schema": "aos.activation.graph", "nodes": {}, "order": []}
        for event in self.flight["boundaries"]:
            event["action"] = "remove"
        self.flight["settled"]["selected"] = {"exists": False, "owners": []}
        self.flight["expectedSelected"] = copy.deepcopy(self.flight["settled"]["selected"])
        cells, _ = self.run_cohort()
        self.assertTrue(cells[0]["postconditions"]["at-most-one-resource-owner"]["passed"])

    def test_readonly_inspection_never_supplies_live_authority(self):
        self.flight["journalAfter"]["liveStateVerified"] = True
        with self.assertRaisesRegex(RuntimeError, "unexpected fields"):
            self.run_cohort()

    def test_missing_observation_return_rejects_pending_recovery(self):
        self.flight["boundaries"].pop()
        with self.assertRaisesRegex(RuntimeError, "observed before recovery"):
            self.run_cohort()

    def test_outcome_without_matching_durable_intent_fails(self):
        self.flight["journalAfter"] = copy.deepcopy(self.flight["journalAfter"])
        self.flight["journalAfter"]["records"][2]["dispatch"] = (
            self.flight["journalAfter"]["records"][2]["dispatch"] | {"revision": "other-intent"}
        )
        with self.assertRaisesRegex(RuntimeError, "differs from its durable intent"):
            self.run_cohort()

    def test_removed_framework_audit_argument_has_no_compatibility_route(self):
        cohort = cohort_module()
        with self.assertRaises(TypeError):
            cohort.build_cells(
                {},
                {},
                [],
                {},
                {},
                "sha256:" + "a" * 64,
                "sha256:" + "b" * 64,
                runtime_audit={"cells": {"synthetic": {}}},
            )

    def test_real_fleet_producer_bytes_are_accepted_by_independent_consumer(self):
        cohort = cohort_module()
        producer = fleet_producer()
        observation = producer.NativeObservation(
            self.flight["selectedGraph"],
            self.flight["boundaries"][0],
            self.flight["journalBefore"],
            self.flight["journalAfter"],
            self.flight["boundaries"],
            self.flight["baseline"],
            self.flight["unsettled"],
            self.flight["settled"],
            self.flight["expectedSelected"],
        )
        builder = producer.NativeEvidence(self.matrix, [self.cell_id])
        builder.retain(self.cell_id, observation)
        subjects, evidence, probes = builder.finish()

        self.assertEqual(subjects[self.cell_id], self.subject)
        self.assertEqual(evidence[self.cell_id], canonical_bytes(self.flight))
        package_subject = {
            "schema": cohort.QUALIFICATION_SUBJECT_SCHEMA,
            "matrixSpecDigest": digest_sha256(self.matrix),
            "operations": self.matrix["surface"]["adapters"],
        }
        cells, count = cohort.build_cells(
            self.matrix,
            probes,
            [self.cell_id],
            subjects,
            evidence,
            "sha256:" + "a" * 64,
            "sha256:" + "b" * 64,
            qualification_subject=package_subject,
        )
        self.assertEqual(count, 4)
        self.assertEqual(cells[0]["id"], self.cell_id)
