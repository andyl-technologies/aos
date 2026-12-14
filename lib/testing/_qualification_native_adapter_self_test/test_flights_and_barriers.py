"""Tests native flights, rejections, dependency barriers, pending control, and retained state."""

from __future__ import annotations

import copy
import json

from .fixtures import (
    NativeCohortTestBase,
    canonical_bytes,
    digest_sha256,
    fleet_producer,
)


class NativeFlightsAndBarriersTests(NativeCohortTestBase):
    """Covers flights, rejections, foreign isolation, dependency barriers, controls, and retained state."""

    def test_native_flight_proves_distinct_semantic_postconditions(self):
        cells, count = self.run_cohort()
        self.assertEqual(count, 4)
        probes = cells[0]["probes"]
        self.assertEqual(len({probe["observation_digest"] for probe in probes.values()}), 4)
        self.assertTrue(all(value["passed"] for value in cells[0]["postconditions"].values()))

    def test_native_rejection_preserves_pending_intent_and_independent_oracle(self):
        self.rejection()
        self.cell["postconditions"].append("uncertain-invocation-not-replayed")
        self.cell["postcondition_kinds"]["uncertain-invocation-not-replayed"] = "native-dispatch-inventory"

        _, count = self.run_cohort()

        self.assertEqual(count, 5)

    def test_failed_observation_transport_preserves_uncertainty_without_replay(self):
        self.rejection()
        self.flight["boundaries"] = [
            event for event in self.flight["boundaries"]
            if event["boundary"] != "observation-returned"
        ]
        self.cell["postconditions"].append("uncertain-invocation-not-replayed")
        self.cell["postcondition_kinds"]["uncertain-invocation-not-replayed"] = "native-dispatch-inventory"
        _, count = self.run_cohort()
        self.assertEqual(count, 5)

    def test_uncertain_recovery_still_requires_actual_observation_attempt(self):
        self.rejection()
        self.flight["boundaries"] = self.flight["boundaries"][:2]
        with self.assertRaisesRegex(RuntimeError, "not observed"):
            self.run_cohort()

    def test_foreign_refusal_preserves_independent_selected_and_foreign_witnesses(self):
        self.foreign_rejection()
        _, count = self.run_cohort()
        self.assertEqual(count, 5)

    def test_foreign_refusal_cannot_mutate_selected_foreign_target(self):
        self.foreign_rejection()
        self.flight["settled"]["selected"]["unexpectedMutation"] = True
        self.flight["expectedSelected"] = copy.deepcopy(self.flight["settled"]["selected"])
        with self.assertRaisesRegex(RuntimeError, "foreign target changed"):
            self.run_cohort()

    def test_dependency_barrier_respects_apply_and_reversed_remove_order(self):
        for action in ("apply", "remove"):
            with self.subTest(action=action):
                self.setUp()
                self.dependency_rejection(action)
                _, count = self.run_cohort()
                self.assertEqual(count, 5)

    def test_dependency_producer_bytes_match_independent_consumer(self):
        for action in ("apply", "remove"):
            with self.subTest(action=action):
                self.setUp()
                self.dependency_rejection(action)
                producer = fleet_producer()
                barrier = self.flight["dependencyBarrier"]
                observation = producer.NativeDependencyBlock(
                    self.flight["selectedGraph"],
                    self.flight["boundaries"][0],
                    self.flight["journalBefore"],
                    self.flight["journalAfter"],
                    self.flight["boundaries"],
                    self.flight["baseline"],
                    self.flight["settled"],
                    self.flight["expectedSelected"],
                    self.flight["failureReceipt"],
                    barrier["effect"],
                    barrier["baseline"],
                    barrier["settled"],
                )
                builder = producer.NativeEvidence(self.matrix, [self.cell_id])
                builder.retain_dependency_block(self.cell_id, observation)
                subjects, evidence, _ = builder.finish()
                self.subject = subjects[self.cell_id]
                self.flight = json.loads(evidence[self.cell_id])
                _, count = self.run_cohort(evidence[self.cell_id])
                self.assertEqual(count, 5)

    def test_dependency_barrier_requires_actual_graph_relation(self):
        self.dependency_rejection()
        self.flight["selectedGraph"]["nodes"]["blocked"]["dependencies"] = []
        self.subject["selectedGraphDigest"] = digest_sha256(self.flight["selectedGraph"])
        for phase in ("journalBefore", "journalAfter"):
            self.flight[phase]["desired"] = copy.deepcopy(self.flight["selectedGraph"])
        with self.assertRaisesRegex(RuntimeError, "scheduling relation"):
            self.run_cohort()

    def test_dependency_barrier_cannot_hide_physical_child_change(self):
        self.dependency_rejection()
        self.flight["dependencyBarrier"]["settled"]["selected"]["exists"] = True
        with self.assertRaisesRegex(RuntimeError, "dependent or its foreign witness changed"):
            self.run_cohort()

    def test_read_only_mount_precondition_preserves_exact_physical_witness(self):
        self.read_only_account_precondition()
        self.run_cohort()

    def test_read_only_mount_precondition_rejects_writable_or_unbounded_identity(self):
        self.read_only_account_precondition()
        for field, value in (("options", ["rw"]), ("mountId", True), ("path", "/etc/passwd")):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.flight)
                for phase in ("baseline", "settled"):
                    changed[phase]["selected"]["precondition"][field] = value
                changed["expectedSelected"] = changed["settled"]["selected"]
                with self.assertRaises(RuntimeError):
                    self.run_cohort(canonical_bytes(changed))

    def test_native_rejection_cannot_hide_a_second_attempt(self):
        self.rejection()
        self.flight["boundaries"].append(self.flight["boundaries"][1])
        self.flight["dispatchInventory"]["dispatchAttemptCount"] = 2

        with self.assertRaisesRegex(RuntimeError, "attempted a replay"):
            self.run_cohort()

    def test_native_rejection_cannot_claim_a_completed_outcome(self):
        completed = copy.deepcopy(self.flight["journalAfter"])
        self.rejection("fail-manager-after-dispatch-attempt")
        self.flight["journalAfter"] = completed

        with self.assertRaisesRegex(RuntimeError, "pending intent"):
            self.run_cohort()

    def test_real_rejection_producer_bytes_are_accepted_by_independent_consumer(self):
        self.rejection()
        producer = fleet_producer()
        observation = producer.NativeRejection(
            self.flight["selectedGraph"],
            self.flight["boundaries"][0],
            self.flight["journalBefore"],
            self.flight["journalAfter"],
            self.flight["boundaries"],
            self.flight["baseline"],
            self.flight["settled"],
            self.flight["expectedSelected"],
            self.flight["failureReceipt"],
        )
        builder = producer.NativeEvidence(self.matrix, [self.cell_id])

        builder.retain_rejection(self.cell_id, observation)
        subjects, evidence, _ = builder.finish()
        _, count = self.run_cohort(evidence[self.cell_id])

        self.assertEqual(subjects[self.cell_id], self.subject)
        self.assertEqual(evidence[self.cell_id], canonical_bytes(self.flight))
        self.assertEqual(count, 4)

    def test_actual_control_producer_bytes_match_independent_consumer(self):
        for scenario in ("cancel-pending-invocation", "expire-invocation-deadline"):
            with self.subTest(scenario=scenario):
                self.setUp()
                self.pending_control(scenario)
                producer = fleet_producer()
                observation = producer.NativePendingControl(
                    self.flight["selectedGraph"],
                    self.flight["boundaries"][0],
                    self.flight["journalBefore"],
                    self.flight["journalAfter"],
                    self.flight["boundaries"],
                    self.flight["baseline"],
                    self.flight["settled"],
                    self.flight["expectedSelected"],
                    self.flight["failureReceipt"],
                    self.flight["controlReceipt"],
                )
                builder = producer.NativeEvidence(self.matrix, [self.cell_id])

                builder.retain_pending_control(self.cell_id, observation)
                subjects, evidence, _ = builder.finish()
                _, count = self.run_cohort(evidence[self.cell_id])

                self.assertEqual(subjects[self.cell_id], self.subject)
                self.assertEqual(evidence[self.cell_id], canonical_bytes(self.flight))
                self.assertEqual(count, 4)

    def test_cancellation_rejects_attempt_after_held_intent(self):
        self.pending_control("cancel-pending-invocation")
        self.flight["boundaries"].append(self.flight["boundaries"][0] | {"boundary": "dispatch-started"})
        self.flight["dispatchInventory"]["dispatchAttemptCount"] = 1

        with self.assertRaisesRegex(RuntimeError, "attempted a replay"):
            self.run_cohort()

    def test_deadline_requires_selected_timeout_and_elapsed_limit(self):
        self.pending_control("expire-invocation-deadline")
        for field, value in (("elapsedMillis", 1999), ("timeoutMillis", 1999)):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.flight)
                changed["controlReceipt"][field] = value
                with self.assertRaisesRegex(RuntimeError, "selected timeout"):
                    self.run_cohort(canonical_bytes(changed))

    def test_retained_producer_bytes_preserve_logical_and_actual_actions(self):
        for scenario in (
            "activate-retained-target",
            "retain-persistent-orphan",
            "retire-explicit-persistent-target",
        ):
            with self.subTest(scenario=scenario):
                self.setUp()
                evidence = self.retained_transition(scenario)
                _, count = self.run_cohort(evidence)
                self.assertEqual(count, 4)
                self.assertEqual(self.flight["priorReceipt"]["dispatch"]["action"], "apply")

    def test_persistent_orphan_cannot_fabricate_remove_receipt(self):
        self.retained_transition("retain-persistent-orphan")
        self.flight["priorReceipt"]["dispatch"]["action"] = "remove"
        with self.assertRaisesRegex(RuntimeError, "fabricates"):
            self.run_cohort()

    def test_retained_target_cannot_change_physical_identity(self):
        self.retained_transition("retain-persistent-orphan")
        self.flight["settled"]["selected"]["changedInode"] = True
        self.flight["expectedSelected"] = self.flight["settled"]["selected"]
        with self.assertRaisesRegex(RuntimeError, "original target"):
            self.run_cohort()
