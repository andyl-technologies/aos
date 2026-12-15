"""Runs actual image flights from an authenticated future native evaluation.

Preparation authenticates and indexes the candidate without boot selection.
Operator sources select the exact retained effect afterward. Independent slot,
UKI, firmware and boot readings remain separate from checked activation journals.
"""

import hashlib
import json
import shlex

from _ability_effect_boundary_oracles import (
    inject_owned_conflict as _inject_owned_conflict,
    observe_dependent_guest,
    observe_image_guest,
    select_image_dependency,
    select_image_effect,
    suspend_dispatched_handler as _suspend_dispatched_handler,
)
from _native_image_common import (
    IMAGE_STATE,
    read_image_state,
    select_active_image_record,
    stable_entry_name,
    write_guest_file_b64,
)

ROOT = "/var/lib/aos/native-image-flights"
OPERATIONS = {"imageRollout", "imageSelection", "imageRetirement"}
ORACLE_TOP = None


def read_json(path):
    """Uses the common bounded reader for real guest state."""
    return NATIVE_FLIGHT.read_json(path)


def image_state():
    """Requires the actual durable native image index."""
    return read_image_state(
        read_json, error_message="image flight encountered another index format"
    )


def image_record(top):
    """Requires one physical entitlement for an exact authenticated image."""
    return select_active_image_record(image_state(), top)


def write_worktree(path, source, retire=None):
    """Authors ordinary source options; package admission precedes this step."""
    body = "{ lib, ... }: { imports = [ " + source + " ];\n" + IMAGE_SETUP_BODY + OBSERVER_HOST_MODULE
    if retire is not None:
        body += "aos.activation.retire = " + json.dumps([retire]) + ";\n"
    body += "}\n"
    runtime.succeed(f"{COREUTILS}/install -d -m0700 {shlex.quote(path)}")
    write_guest_file_b64(runtime, COREUTILS, path + "/image.nix", body)
    return path


def apply_source(path, label):
    """Uses the real package manager and its ordinary retained source transaction."""
    runtime.succeed(
        f"{APM} switch --worktree {shlex.quote(path)} --eval-root {ROOT}/{shlex.quote(label)}",
        timeout=1800,
    )


def prepare_candidate():
    """Checks public preparation preserved both running and preferred authority."""
    runtime.assert_published_image("predecessor")
    runtime.stage_published_candidate()
    before = observe()
    qualified = " --qualified" if IMAGE_PURPOSE != "selection" else ""
    record = json.loads(runtime.succeed(f"{APM} --json --yes image prepare aos{qualified}", timeout=3600))
    if (record["toplevel"], record["native_executor_ref"], record["boot_artifact_contract"]) != (
        IMAGE_CANDIDATE_TOP,
        IMAGE_CANDIDATE_EXECUTOR,
        IMAGE_CANDIDATE_CONTRACT,
    ):
        raise RuntimeError("prepared signed candidate differs from the case-bound future inputs")
    after = observe()
    for key in ("running", "preferred"):
        if before["selected"][key] != after["selected"][key]:
            raise RuntimeError("preparation changed active boot authority")
    return record


def observe():
    """Reads live firmware/UKI bytes and a foreign file independently in the guest."""
    return observe_image_guest(runtime, PYTHON, ORACLE_TOP or IMAGE_CANDIDATE_TOP)


def select_effect(cell, adapter):
    """Requires the exact operation, handler and image tuple in the signed carrier."""
    return select_image_effect(
        SELECTED_EVALUATION_GRAPH,
        cell,
        adapter,
        {
            "predecessor": (IMAGE_PREDECESSOR_TOP, IMAGE_PREDECESSOR_EXECUTOR, IMAGE_PREDECESSOR_CONTRACT),
            "candidate": (IMAGE_CANDIDATE_TOP, IMAGE_CANDIDATE_EXECUTOR, IMAGE_CANDIDATE_CONTRACT),
        },
    )


def launch(flight):
    """Uses normal source switching; recovery can span a real machine reboot."""
    if IMAGE_PURPOSE == "qualified" and flight.cell["action"] == "apply":
        runtime.expect_published_image("candidate")
    NATIVE_FLIGHT.start(flight)


def wait_commit(event):
    """Requires the original transaction's actual durable native commit."""
    journal = shlex.quote(NATIVE_FLIGHT.JOURNAL)
    transaction = shlex.quote(event["transaction"])
    runtime.wait_until_succeeds(
        f"{AOS} ability journal {journal} --format json | {JQ} -e --arg t {transaction} "
        '\'.pending == null and any(.records[]; .event == "commit" and .transaction == $t)\'',
        timeout=3600,
    )
    if IMAGE_PURPOSE == "qualified" and event["action"] == "apply":
        runtime.assert_published_image("candidate")


def run_interruption(flight, expected):
    """Retains actual native recovery frames across process loss and boot."""
    boundary = NATIVE_EVIDENCE.SCENARIO_BOUNDARIES[flight.cell["scenario"]["id"]]
    sequence = flight.unit
    runtime.succeed(f"{COREUTILS}/rm -f {NATIVE_FLIGHT.HELD} {NATIVE_FLIGHT.CONTINUE}")
    NATIVE_FLIGHT.select(flight, "intent-durable", sequence + "-baseline", "pause")
    launch(flight)
    event = NATIVE_FLIGHT.wait_held(flight, sequence + "-baseline", "intent-durable")
    baseline = observe()
    if boundary != "intent-durable":
        NATIVE_FLIGHT.select(flight, boundary, sequence, "disconnect")
        NATIVE_FLIGHT.write_canonical(NATIVE_FLIGHT.CONTINUE, {"sequence": sequence + "-baseline"})
        event = NATIVE_FLIGHT.wait_held(flight, sequence, boundary)
    unsettled = observe()
    NATIVE_FLIGHT.stop_interrupted(flight)
    before = NATIVE_FLIGHT.inspect()
    runtime.succeed(f"{COREUTILS}/rm -f {NATIVE_FLIGHT.TARGET}")
    launch(flight)
    wait_commit(event)
    after = NATIVE_FLIGHT.inspect()
    boundaries = [json.loads(line) for line in NATIVE_FLIGHT.read_bounded(NATIVE_FLIGHT.EVENTS).splitlines()]
    NATIVE_BUILDER.retain(
        flight.cell["id"],
        NATIVE_EVIDENCE.NativeObservation(
            SELECTED_EVALUATION_GRAPH, event, before, after, boundaries,
            baseline, unsettled, observe(), expected,
        ),
    )


def stable_entry(path):
    """Normalizes the actual counted UKI name to its firmware selection ID."""
    return stable_entry_name(path)


def current_reference_graph():
    """Reads the checked committed source graph used by retained transitions."""
    target = runtime.succeed(f"{COREUTILS}/readlink /var/lib/profiles/system/current").strip()
    generation = int(target.rsplit("gen-", 1)[1])
    document = json.loads(
        runtime.succeed(f"{AOS} ability diagnostic /var/lib/profiles/system {generation} --audience deployment")
    )
    return document["desired"]["graph"]


def establish_lease(source, qualified):
    """Completes the actual lease precondition before testing its retirement."""
    worktree = write_worktree(ROOT + "/lease", source)
    if qualified:
        runtime.expect_published_image("candidate")
        unit = "native-image-lease-precondition"
        runtime.succeed(
            f"{SYSTEMD_RUN} --quiet --unit={unit} --property=Type=exec "
            f"{APM} switch --worktree {shlex.quote(worktree)} --eval-root {ROOT}/lease-evaluation"
        )
        runtime.wait_until_succeeds(
            f'test "$({COREUTILS}/readlink /run/current-system)" = {shlex.quote(IMAGE_CANDIDATE_TOP)}',
            timeout=3600,
        )
        runtime.wait_until_succeeds(
            f"{AOS} ability journal {NATIVE_FLIGHT.JOURNAL} --format json | {JQ} -e '.pending == null and .completed != null'",
            timeout=3600,
        )
    else:
        apply_source(worktree, "lease-evaluation")
        runtime.expect_published_image("candidate")
        runtime.reboot(timeout=600)
    runtime.assert_published_image("candidate")
    return worktree


def expire_lease(node):
    """Advances actual fixture time past the authenticated operation deadline."""
    deadline = node["input"]["rollout"]["retention-expires-at-millis"]
    runtime.succeed(f"{COREUTILS}/date -s @{deadline // 1000 + 1}")


def suspend_dispatched_handler(flight, node):
    """Blocks only the exact child of the controlled manager for a real deadline."""
    _suspend_dispatched_handler(runtime, SYSTEMCTL, SYSTEMD_RUN, PYTHON, ROOT, flight, node)


def inject_owned_conflict(expected, node, after_result=False):
    """Alters only case-bound mutable image bytes, leaving the signed index intact."""
    _inject_owned_conflict(runtime, MOUNT, PYTHON, ORACLE_TOP or IMAGE_CANDIDATE_TOP, node, after_result)
    expected.clear()
    expected.update(observe()["selected"])


def dependent_oracle(remove):
    """Reads the actual reverse-order directory or forward-order systemd unit."""
    return observe_dependent_guest(runtime, SYSTEMCTL, PYTHON, remove)


def selected_dependency(graph, effect, remove):
    """Requires the real edge supplied by the fixture's native managers."""
    return select_image_dependency(graph, effect, remove)


def run():
    """Requires one fresh physical image context for each selected domain cell."""
    global ORACLE_TOP
    if len(COHORT_CELLS) != 1:
        raise RuntimeError("physical image flights require one independently booted case per execution")
    runtime.succeed(f"{COREUTILS}/install -d -m0700 {ROOT}")
    runtime.succeed("printf '%s\n' foreign-image-flight > /var/lib/aos/native-image-flight-foreign")
    runtime.succeed(f"{COREUTILS}/chmod 0600 /var/lib/aos/native-image-flight-foreign")
    baseline = write_worktree(ROOT + "/baseline", IMAGE_BASELINE_SOURCE)
    apply_source(baseline, "baseline")
    candidate = prepare_candidate()
    cells = {cell["id"]: cell for cell in MATRIX_SPEC["cells"]}
    adapters = {adapter["adapter"]: adapter for adapter in MATRIX_SPEC["surface"]["adapters"]}
    cell = cells[COHORT_CELLS[0]]
    adapter = adapters[cell["adapter"]]
    effect, node = select_effect(cell, adapter)
    if cell["operation"]["ability"] not in OPERATIONS:
        raise RuntimeError("closed image cohort selected another operation")

    scenario = cell["scenario"]["id"]
    source = IMAGE_SCENARIO_SOURCE
    source_path = write_worktree(ROOT + "/scenario", source)
    original = None
    retained = {"activate-retained-target", "retain-persistent-orphan", "retire-explicit-persistent-target"}
    if IMAGE_PURPOSE == "retirement":
        establish_lease(IMAGE_QUALIFIED_SOURCE, True)
        expire_lease(node)
        ORACLE_TOP = IMAGE_PREDECESSOR_TOP
    if cell["action"] == "remove" or scenario in retained:
        if IMAGE_PURPOSE == "retirement":
            apply_source(source_path, "retirement-precondition")
        else:
            establish_lease(source, IMAGE_PURPOSE == "qualified")
            ORACLE_TOP = IMAGE_PREDECESSOR_TOP
        original = current_reference_graph()
        if original["nodes"].get(effect) != node:
            raise RuntimeError("retained image effect differs from the admitted scenario graph")
        if cell["action"] == "remove" or scenario == "retire-explicit-persistent-target":
            expire_lease(node)
        if scenario != "activate-retained-target":
            retirement = effect if cell["action"] == "remove" or scenario == "retire-explicit-persistent-target" else None
            source_path = write_worktree(ROOT + "/withdraw", IMAGE_BASELINE_SOURCE, retirement)

    unit = "native-image-" + hashlib.sha256(cell["id"].encode()).hexdigest()[:20]
    flight = NATIVE_FLIGHT.NativeFlight(cell, effect, source_path, unit, original)
    expected = observe()["selected"]
    if scenario in retained:
        if scenario == "retire-explicit-persistent-target" and IMAGE_PURPOSE != "retirement":
            expected.update(owners=[], uki=None)
        NATIVE_FLIGHT.run_retained_transition(flight, NATIVE_BUILDER, observe, expected)
        return
    if scenario == "cancel-pending-invocation":
        NATIVE_FLIGHT.run_pending_control(flight, NATIVE_BUILDER, observe, expected, launch=NATIVE_FLIGHT.start)
        return
    if scenario == "expire-invocation-deadline":
        NATIVE_FLIGHT.run_pending_control(
            flight, NATIVE_BUILDER, observe, expected,
            prepare_block=lambda: suspend_dispatched_handler(flight, node),
            launch=NATIVE_FLIGHT.start,
        )
        receipt = read_json(ROOT + "/deadline-substrate.json")
        if receipt["executable"] != node["handler"]["executable"]:
            raise RuntimeError("deadline did not block the selected immutable handler")
        return
    if scenario == "block-dependent-effect":
        graph = original or SELECTED_EVALUATION_GRAPH
        flight = NATIVE_FLIGHT.NativeFlight(cell, effect, source_path, unit, graph)
        dependent = selected_dependency(graph, effect, cell["action"] == "remove")
        NATIVE_FLIGHT.run_dependency_block(
            flight, NATIVE_BUILDER, observe, expected, dependent,
            lambda: dependent_oracle(cell["action"] == "remove"),
            lambda: inject_owned_conflict(expected, node),
            launch=NATIVE_FLIGHT.start,
        )
        return
    if scenario in {"fail-manager-after-dispatch-attempt", "reject-uncertain-recovery", "reject-foreign-resource-mutation"}:
        NATIVE_FLIGHT.run_rejection(
            flight, NATIVE_BUILDER, observe, expected,
            lambda: inject_owned_conflict(expected, node, scenario == "reject-uncertain-recovery"),
            launch=launch,
            interruption_boundary="dispatch-started" if cell["action"] == "remove" else "dispatch-returned",
        )
        return
    if scenario not in NATIVE_EVIDENCE.SCENARIO_BOUNDARIES:
        raise RuntimeError("image cell has no implemented physical proof; qualification remains incomplete")
    if IMAGE_PURPOSE == "retirement" or cell["action"] == "remove":
        if IMAGE_PURPOSE != "retirement" or cell["action"] == "apply":
            expected.update(owners=[], uki=None)
    else:
        evidence = candidate["boot_provider_state"]["evidence"]
        expected["preferred"] = stable_entry(evidence["installed-entry"])
        if IMAGE_PURPOSE == "qualified":
            expected["running"] = IMAGE_CANDIDATE_TOP
    run_interruption(flight, expected)
