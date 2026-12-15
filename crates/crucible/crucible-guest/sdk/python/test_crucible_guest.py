"""Unit tests for the Crucible Python guest SDK."""

from __future__ import annotations

import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from crucible_guest import (  # noqa: E402
    BoolSpec,
    CrucibleClient,
    DiscreteSpec,
    DuplicateSelectableError,
    GroupMember,
    GroupSpec,
    InvalidReplyError,
    TransportError,
    U64Spec,
    UnknownSelectableError,
    ValidationError,
)

FAST_ID = "01" * 32
SAFE_ID = "02" * 32


def _write_mock_crucible_guest(directory: Path, log_path: Path, *, mode: str = "ok") -> Path:
    script_path = directory / "mock-crucible-guest"
    python_exe = sys.executable
    script_body = f"""#!{python_exe}
import json, sys
log_path = {str(log_path)!r}
mode = {mode!r}
args = sys.argv[1:]
with open(log_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")
if mode == "fail":
    sys.stderr.write("doorbell unavailable\\n")
    raise SystemExit(1)
if mode == "bad-reply":
    print("u64=999")
    raise SystemExit(0)
if args[:2] == ["selectable", "choose-bool"]:
    print("boolean=true")
elif args[:2] == ["selectable", "choose-u64"]:
    print("u64=7")
elif args[:2] == ["selectable", "choose-discrete"]:
    print("discrete={FAST_ID}")
elif args[:2] == ["selectable", "choose-group"]:
    print("recovery.fast=boolean:false")
    print("recovery.retries=u64:5")
    print("recovery.strategy=discrete:{FAST_ID}")
elif args[:1] == ["get-random"]:
    width = int(args[1])
    sample = bytes([0x78, 0x56, 0x34, 0x12, 0xef, 0xcd, 0xab, 0x90])
    print(sample[:width].hex())
"""
    script_path.write_text(script_body, encoding="utf-8")
    script_path.chmod(script_path.stat().st_mode | stat.S_IXUSR)
    return script_path


class CrucibleClientTests(unittest.TestCase):
    def test_context_manager_typed_handles_and_specs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            log_path = tmp_dir / "invocations.jsonl"
            mock_bin = _write_mock_crucible_guest(tmp_dir, log_path)

            with CrucibleClient(
                binary=str(mock_bin),
                fallback=True,
                timeout=10.0,
                env={},
                auto_test_done=True,
            ) as client:
                self.assertFalse(client.fallback_active)

                fast_sel = client.register(BoolSpec("feature.fast_path", default=False))
                retry_sel = client.register(
                    U64Spec("retry.limit", minimum=1, maximum=9, default=3, step=2, unit="quanta")
                )
                policy_sel = client.register(
                    DiscreteSpec(
                        "recovery.policy",
                        default_id=SAFE_ID,
                        alternatives={FAST_ID: "fast", SAFE_ID: "safe"},
                    )
                )
                bundle_sel = client.register(
                    GroupSpec(
                        "recovery.bundle",
                        node="router-a",
                        adapter="envoy.recovery",
                        version=1,
                        members=[
                            GroupMember.boolean("recovery.fast", default=True),
                            GroupMember.u64(
                                "recovery.retries",
                                minimum=1,
                                maximum=9,
                                default=3,
                                step=2,
                                unit="count",
                            ),
                            GroupMember.discrete(
                                "recovery.strategy",
                                default_id=SAFE_ID,
                                alternatives={FAST_ID: "fast", SAFE_ID: "safe"},
                            ),
                        ],
                    )
                )
                client.setup_complete()

                self.assertEqual(client.next_register_sequence, 5)
                self.assertTrue(fast_sel.choose("req/1"))
                self.assertEqual(retry_sel.choose("req/1"), 7)
                chosen_policy = policy_sel.choose("req/1")
                self.assertEqual(chosen_policy, FAST_ID)
                self.assertEqual(policy_sel.label_for(chosen_policy), "fast")
                self.assertEqual(
                    bundle_sel.choose("req/1"),
                    {
                        "recovery.fast": False,
                        "recovery.retries": 5,
                        "recovery.strategy": FAST_ID,
                    },
                )
                self.assertEqual(client.next_request_sequence, 5)

                self.assertEqual(client.random_bytes(4, "backoff"), b"\x78\x56\x34\x12")
                self.assertEqual(client.random_u64("backoff"), 0x90ABCDEF12345678)

                client.event("selection.applied", {"policy": "fast"}, retries=7)
                client.coverage("fast-path")
                client.assert_always("inv.retries", "retries bounded", True)
                client.assert_sometimes("cov.fast", "fast path seen", False)
                client.reachable("boot.ok", "boot completed")
                client.unreachable("bug.dead", "unreachable branch")
                client.measurement_begin("latency", "req/1")
                client.metric_sample("latency", "req/1", "ok", "bool", True)
                client.measurement_end("latency", "req/1")
                client.semantic_marker("phase.done", "req/1", {"step": ("u64", 2)})

            invocations = [
                json.loads(line)
                for line in log_path.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(
                invocations[0],
                ["selectable", "register-bool", "1", "feature.fast_path", "false"],
            )
            self.assertEqual(
                invocations[1],
                ["selectable", "register-u64", "2", "retry.limit", "1", "9", "2", "3", "quanta"],
            )
            self.assertEqual(invocations[-1], ["test-done"])

    def test_automatic_fallback_outside_crucible(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            log_path = tmp_dir / "fail.jsonl"
            fail_bin = _write_mock_crucible_guest(tmp_dir, log_path, mode="fail")

            client = CrucibleClient(binary=str(fail_bin), fallback=True, env={})
            fast_sel = client.register_bool("feature.fast_path", default=True)
            self.assertTrue(client.fallback_active)
            retry_sel = client.register_u64(
                "retry.limit", minimum=1, maximum=9, default=5, step=2
            )
            policy_sel = client.register_discrete(
                "recovery.policy",
                default_id=SAFE_ID,
                alternatives={FAST_ID: "fast", SAFE_ID: "safe"},
            )
            bundle_sel = client.register_group(
                "bundle",
                node="node-a",
                adapter="app.adapter",
                members=[
                    GroupMember.boolean("flag", default=False),
                    GroupMember.u64("count", minimum=0, maximum=10, default=4),
                ],
            )
            client.setup_complete()

            self.assertTrue(fast_sel.choose("req/1"))
            self.assertEqual(retry_sel.choose("req/1"), 5)
            self.assertEqual(policy_sel.choose("req/1"), SAFE_ID)
            self.assertEqual(bundle_sel.choose("req/1"), {"flag": False, "count": 4})
            self.assertEqual(len(client.random_bytes(4, "stream")), 4)
            self.assertTrue(0 <= client.random_u64("stream") < (1 << 64))
            client.event("ok", status="fallback")
            client.test_done()

            self.assertEqual(len(log_path.read_text(encoding="utf-8").splitlines()), 1)

    def test_strict_mode_and_invalid_reply(self) -> None:
        strict = CrucibleClient(binary="/nonexistent/crucible-guest", fallback=False, env={})
        with self.assertRaises(TransportError):
            strict.setup_complete()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            log_path = tmp_dir / "bad.jsonl"
            bad_bin = _write_mock_crucible_guest(tmp_dir, log_path, mode="bad-reply")
            client = CrucibleClient(binary=str(bad_bin), fallback=True, env={})
            retry = client.register_u64("retry.limit", minimum=1, maximum=9, default=3, step=2)
            with self.assertRaises(InvalidReplyError):
                retry.choose("req/1")

    def test_validation_and_typed_errors_in_fallback_mode(self) -> None:
        client = CrucibleClient(
            binary="/nonexistent/crucible-guest",
            fallback=True,
            env={"CRUCIBLE_GUEST_DISABLE": "1"},
        )
        self.assertTrue(client.fallback_active)

        with self.assertRaises(ValidationError):
            client.register_u64("bad.step", minimum=1, maximum=9, default=4, step=2)
        with self.assertRaises(ValidationError):
            client.register_bool("bad id!", default=True)
        with self.assertRaises(UnknownSelectableError):
            client.choose_bool("unregistered", "req/1")

        client.register_bool("dup.id", default=False)
        with self.assertRaises(DuplicateSelectableError):
            client.register_bool("dup.id", default=True)

        with self.assertRaises(ValidationError):
            client.random_bytes(0)
        with self.assertRaises(ValidationError):
            client.event("ev", {"": "v"})
        self.assertEqual(client.next_register_sequence, 2)
        self.assertEqual(client.next_request_sequence, 1)


if __name__ == "__main__":
    unittest.main()
