"""Unit tests for the shared Bazel execution-log JSON stream loader."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from _events import execution_events, load_events
import verify_cache
import verify_exec_log
import verify_local_reapi


class EventsLoaderTest(unittest.TestCase):
    def test_loads_successive_json_objects_and_empty_stream(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stream = root / "execution.json"
            stream.write_text('{"mnemonic": "Rustc", "cacheHit": true}\n  {"mnemonic": "CppCompile"}\n')
            self.assertEqual(
                load_events(stream),
                [{"mnemonic": "Rustc", "cacheHit": True}, {"mnemonic": "CppCompile"}],
            )

            empty = root / "empty.json"
            empty.write_text("   \n\t ")
            self.assertEqual(load_events(empty), [])

    def test_execution_events_reads_build_evidence_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            build = Path(tmp) / "build"
            evidence = build / "evidence"
            evidence.mkdir(parents=True)
            (evidence / "execution.json").write_text('{"targetLabel": "//a:b"}{"targetLabel": "//c:d"}')

            self.assertEqual(
                execution_events(build),
                [{"targetLabel": "//a:b"}, {"targetLabel": "//c:d"}],
            )

    def test_verifiers_share_event_loader(self) -> None:
        self.assertIs(verify_cache.execution_events, execution_events)
        self.assertIs(verify_exec_log.load_events, load_events)
        self.assertIs(verify_local_reapi.load_events, load_events)


if __name__ == "__main__":
    unittest.main()
