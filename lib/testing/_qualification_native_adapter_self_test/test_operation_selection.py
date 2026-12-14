"""Tests terminal operation selection across composition graphs."""

from __future__ import annotations

import unittest

from .fixtures import cohort_module


class NativeOperationSelectionTests(unittest.TestCase):
    """Covers selected_terminal_effects resolution and cycle/duplication rejection."""

    def setUp(self):
        self.spec = {"required_operations": [{"ability": "serviceManagement", "name": "realize"}]}
        self.graph = {
            "nodes": {
                "parent": {
                    "identity": ["serviceManagement", "realize", "subject"],
                    "handler": {"kind": "composition", "children": ["child"]},
                },
                "child": {
                    "identity": ["configurationLower", "file", "subject"],
                    "handler": {"kind": "process"},
                },
                "foreign": {
                    "identity": ["filesystem", "entry", "foreign"],
                    "handler": {"kind": "process"},
                },
            }
        }

    def test_composition_selects_actual_terminal_children(self):
        self.assertEqual(cohort_module().selected_terminal_effects(self.spec, self.graph), {"child"})

    def test_missing_semantic_operation_fails(self):
        self.spec["required_operations"][0]["name"] = "missing"
        with self.assertRaises(RuntimeError):
            cohort_module().selected_terminal_effects(self.spec, self.graph)

    def test_duplicate_operation_selection_fails(self):
        self.spec["required_operations"] *= 2
        with self.assertRaises(RuntimeError):
            cohort_module().selected_terminal_effects(self.spec, self.graph)

    def test_cycle_or_missing_child_fails(self):
        for child in ("parent", "absent"):
            with self.subTest(child=child):
                self.graph["nodes"]["parent"]["handler"]["children"] = [child]
                with self.assertRaises(RuntimeError):
                    cohort_module().selected_terminal_effects(self.spec, self.graph)

    def test_missing_selection_fails(self):
        with self.assertRaises(RuntimeError):
            cohort_module().selected_terminal_effects({}, self.graph)
