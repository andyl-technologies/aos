"""Interrupted native initrd activation and checked host receipt fleet test."""

import json
import shlex


def read_json(path):
    return json.loads(target.succeed(f"{COREUTILS}/cat {shlex.quote(path)}"))


def read_identity(path, projection):
    return json.loads(
        target.succeed(
            f"{JQ} -c {shlex.quote(projection)} {shlex.quote(path)}"
        )
    )


def inspect(state):
    view = json.loads(
        target.succeed(
            f"{AOS} ability journal {shlex.quote(state + '/effects.journal')} --format json"
        )
    )
    assert view["schema"] == "aos.activation.inspection", view
    assert view["incompleteTailBytes"] == 0, view
    assert view["pending"] is None, view
    assert view["completed"] is not None, view
    assert view["records"][-1]["event"] == "commit", view
    return view


target.wait_for_unit("aos-ability-host-receiver.service", timeout=180)
target.wait_for_unit("aos-activate.service", timeout=300)
target.wait_for_unit("aos-image-boot-commit.service", timeout=300)
target.succeed("systemctl is-active multi-user.target")

held = read_json(f"{INTERRUPTION_STATE}/held-event.json")
resumed = read_json(f"{INTERRUPTION_STATE}/resumed-event.json")
assert held["sequence"] == "initrd-first-effect", held
assert resumed["sequence"] == held["sequence"], resumed
assert held["event"]["schema"] == "aos.activation.boundary", held
assert held["event"]["boundary"] == "dispatch-returned", held
assert resumed["event"]["boundary"] == "observation-returned", resumed
for field in ("transaction", "effect", "revision", "action", "journal_sequence"):
    assert resumed["event"][field] == held["event"][field], (field, held, resumed)
assert held["event"]["action"] == "apply", held

events = [
    json.loads(line)
    for line in target.succeed(
        f"{COREUTILS}/cat {INTERRUPTION_STATE}/events.jsonl"
    ).splitlines()
]
selected = [
    event
    for event in events
    if all(
        event[field] == held["event"][field]
        for field in ("transaction", "effect", "revision", "action", "journal_sequence")
    )
]
assert [event["boundary"] for event in selected].count("dispatch-returned") == 1, selected
assert "observation-returned" in [event["boundary"] for event in selected], selected

# The production verifier reauthenticates immutable inputs and replays
# durable completion state after switch-root; inspector output is not a
# substitute for this receiving-stage check.
for stage, state in (("initrd", INITRD_STATE), ("host", HOST_STATE)):
    bundle = f"/usr/lib/aos/{stage}/deployment"
    target.succeed(
        f"{PREPARATION} verify-deployment --input {bundle} "
        f"--state-directory {shlex.quote(state)} --nix-store {NIX_STORE}"
    )
    transaction = read_identity(f"{bundle}/transaction.json", "{schema, scope}")
    assert transaction["schema"] == "aos.package.transaction", transaction
    scope = transaction["scope"]
    assert scope == EXPECTED_SCOPES[stage], (stage, scope, EXPECTED_SCOPES[stage])
    evaluation = read_identity(f"{bundle}/evaluation.json", "{schema, scope}")
    assert evaluation["schema"] == "aos.package.evaluation-input", evaluation
    assert evaluation["scope"] == scope, (evaluation["scope"], scope)
    admission_digest = target.succeed(
        f"{COREUTILS}/sha256sum {bundle}/admission.json"
    ).split()[0]
    expected_digest = target.succeed(
        f"{COREUTILS}/cat {bundle}/admission-sha256"
    ).strip()
    assert expected_digest == "sha256:" + admission_digest
    assert read_identity(f"{bundle}/admission.json", "{schema}")["schema"] == "aos.package.admission"
    view = inspect(state)
    assert view["retainedOutputs"], view
    if stage == "initrd":
        dispatches = [
            record
            for record in view["records"]
            if record["event"] == "finished"
            and record.get("dispatch")
            and record["transaction"] == held["event"]["transaction"]
            and record["dispatch"]["effect"] == held["event"]["effect"]
            and record["dispatch"]["journalSequence"] == held["event"]["journal_sequence"]
        ]
        assert len(dispatches) == 1, dispatches
