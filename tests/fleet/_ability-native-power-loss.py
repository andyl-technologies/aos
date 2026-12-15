# Test script extracted from tests/fleet/ability-native-power-loss.nix.
# Embedded via builtins.readFile after fixture prelude and store path exports.

import sys
import types
from pathlib import Path

NATIVE_EVIDENCE_MODEL = types.ModuleType("_native_activation_evidence_model")
sys.modules[NATIVE_EVIDENCE_MODEL.__name__] = NATIVE_EVIDENCE_MODEL
exec(
    compile(
        NATIVE_ACTIVATION_EVIDENCE_MODEL_SRC,
        "_native_activation_evidence_model.py",
        "exec",
    ),
    NATIVE_EVIDENCE_MODEL.__dict__,
)
NATIVE_EVIDENCE = types.ModuleType("native_activation_evidence")
sys.modules[NATIVE_EVIDENCE.__name__] = NATIVE_EVIDENCE
exec(
    compile(NATIVE_ACTIVATION_EVIDENCE_SRC, "native-activation-evidence.py", "exec"),
    NATIVE_EVIDENCE.__dict__,
)
FLIGHT = types.ModuleType("native_activation_flight")
sys.modules[FLIGHT.__name__] = FLIGHT
FLIGHT.__dict__.update(
    {key: value for key, value in globals().items() if not key.startswith("__")}
)
exec(
    compile(NATIVE_ACTIVATION_FLIGHT_SRC, "native-activation-flight.py", "exec"),
    FLIGHT.__dict__,
)

runtime.wait_until_succeeds(
    f"{SYSTEMCTL} is-active --quiet multi-user.target", timeout=600
)
selected_path = "/var/lib/aos/native-domain-qualification-file"
foreign_path = "/var/lib/aos/native-power-loss-foreign"
runtime.succeed(f"printf 'foreign-stable\\n' > {foreign_path}")
foreign_before = runtime.succeed(
    f"{COREUTILS}/stat -c '%d:%i:%u:%g:%a' {foreign_path}; {COREUTILS}/sha256sum {foreign_path}"
)

worktree = write_reference_worktree(
    "/var/lib/aos/native-power-loss-operator",
    {"aos": {"nativeDomainQualification": {"content": "power-loss-native\n"}}},
    OBSERVER_HOST_MODULE,
)
original_graph = current_reference_graph()
selected = [
    (effect, node)
    for effect, node in original_graph["nodes"].items()
    if node["identity"][-3:] == ["configuration", "file", "native-qualification"]
]
assert len(selected) == 1, selected
effect, original_node = selected[0]

flight = FLIGHT.NativeFlight(
    {"action": "apply"}, effect, worktree, "native-power-loss.service"
)
FLIGHT.select(flight, "dispatch-returned", "native-physical-power-loss", "pause")
FLIGHT.start(flight)
held = FLIGHT.wait_held(flight, "native-physical-power-loss", "dispatch-returned")

before = FLIGHT.inspect()
assert before["pending"] is not None, before
assert before["desired"] is not None, before
selected_before = runtime.succeed(
    f"{COREUTILS}/stat -c '%d:%i:%u:%g:%a' {selected_path}; {COREUTILS}/sha256sum {selected_path}"
)
assert runtime.succeed(f"{COREUTILS}/cat {selected_path}") == "power-loss-native\n"

# Persist removal of the future selector before the crash. The held
# invocation stays unacknowledged until QEMU loses power.
runtime.succeed(f"{COREUTILS}/rm -f {FLIGHT.TARGET} && {COREUTILS}/sync {FLIGHT.STATE_ROOT}")
runtime.power_cycle(timeout=600)
runtime.wait_until_succeeds(
    f"{SYSTEMCTL} is-active --quiet multi-user.target", timeout=1200
)

after = FLIGHT.inspect()
assert after["incompleteTailBytes"] == 0, after
assert after["pending"] is None, after
assert after["records"][: len(before["records"])] == before["records"], (before, after)
assert any(
    record["event"] == "commit" and record["transaction"] == held["transaction"]
    for record in after["records"]
), after
assert (
    runtime.succeed(
        f"{COREUTILS}/stat -c '%d:%i:%u:%g:%a' {selected_path}; {COREUTILS}/sha256sum {selected_path}"
    )
    == selected_before
)
assert (
    runtime.succeed(
        f"{COREUTILS}/stat -c '%d:%i:%u:%g:%a' {foreign_path}; {COREUTILS}/sha256sum {foreign_path}"
    )
    == foreign_before
)

events = [json.loads(line) for line in FLIGHT.read_bounded(FLIGHT.EVENTS).splitlines()]
matching = [
    event
    for event in events
    if NATIVE_EVIDENCE.event_identity(event) == NATIVE_EVIDENCE.event_identity(held)
]
assert sum(event["boundary"] == "dispatch-started" for event in matching) == 1, matching
assert any(event["boundary"] == "observation-returned" for event in matching), matching
assert any(event["boundary"] == "outcome-durable" for event in matching), matching

desired = current_reference_graph()
assert desired == before["desired"], desired

# The committed descriptor retains the ordinary admitted operator snapshot.
evaluation = json.loads(
    native_document(f"{COREUTILS}/cat {PROFILE}/current/evaluation.json")
)
assert evaluation["runtimeConfiguration"], evaluation
for authored in evaluation["runtimeConfiguration"]:
    assert authored.startswith("/nix/store/"), authored
    runtime.succeed(f"test -r {shlex.quote(authored)}")
print("native power recovery retained exact intent, source, output, and foreign state")
