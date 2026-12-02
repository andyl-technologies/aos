"""Runs incremental Direct checks and small real workerd integration scenarios.

The development bundle uses the current checkout and a persistent Cargo target.
It is never a fleet qualification artifact. Runtime checks use fresh disposable
SQLite state and a controlled provider instead of the publication stress corpus.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import statistics
import subprocess
import tempfile
import time


class CheckFailure(Exception):
    """Identifies a failed phase whose private output has been retained."""


def interrupt(signum, frame):
    """Lets ordinary termination unwind the active phase's child cleanup."""
    raise KeyboardInterrupt


def provider_timings(root):
    """Reports fixed timing labels from the disposable controlled runtime."""
    allowed = {"provider_response_headers", "provider_response_body", "stage_provider",
               "provider_foreground_capacity", "provider_bulk_capacity", "provider_metadata_capacity"}
    samples = {name: [] for name in allowed}
    logs = list((root / "connected").glob("workerd-*.log"))
    queue_log = root / "queue/runtime.private.log"
    if queue_log.exists():
        logs.append(queue_log)
    for log in logs:
        for phase, elapsed in re.findall(
                r"direct_(?:stage|transport)_timing phase=(\w+) elapsed_millis=(\d+) success=true", log.read_text(errors="replace")):
            if phase in samples:
                samples[phase].append(int(elapsed))
    result = {}
    for phase, values in sorted(samples.items()):
        if values:
            values.sort()
            result[phase] = {"count": len(values), "medianMillis": statistics.median(values),
                             "p95Millis": values[int(.95 * (len(values) - 1))], "maximumMillis": values[-1]}
    (root / "provider-timings.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"controlledProviderTimings": result}), flush=True)


OVERLOAD_DEFAULTS = {
    # Fleet-shaped load against the hybrid fleet's eight-slot pool. A stages
    # small objects; B joins with 16 MiB four-part Content. Two chains per
    # publisher stand for the background completion page and final barrier.
    "AOS_DIRECT_QUEUE_CAPACITY": "8",
    "AOS_DIRECT_OVERLOAD_SECONDS": "240",
    "AOS_DIRECT_OVERLOAD_B_START_SECONDS": "60",
    "AOS_DIRECT_OVERLOAD_A_PIPELINES": "24",
    "AOS_DIRECT_OVERLOAD_A_CONTENT_PERCENT": "5",
    "AOS_DIRECT_OVERLOAD_B_PIPELINES": "16",
    # Three objects per chain pass six foreground acquisitions in one window,
    # about as many as a Complete's reserve, promote copies and closure.
    "AOS_DIRECT_OVERLOAD_CHAIN_OBJECTS": "3",
    # Fleet foreground slots turned over about every 300-400 ms although its
    # S3 answered in about 50 ms; this latency reproduces that slot service
    # time. The shared link makes a 16 MiB verification read take tens of
    # seconds under B's uploads, as the fleet's whole-object reads did.
    "AOS_DIRECT_QUEUE_PROVIDER_MILLIS": "300",
    "AOS_DIRECT_OVERLOAD_LINK_BYTES_PER_SECOND": str(16 * 1024 * 1024),
}

POINTER_DEFAULTS = {
    # Visibility pointers on the same fleet-shaped provider as the overload
    # scope: staged through the isolated lifecycle, or inline through the
    # broker's guard turns in batches. Content pipelines add B-style 16 MiB
    # uploads beside them; zero measures pointers alone.
    "AOS_DIRECT_QUEUE_CAPACITY": "8",
    "AOS_DIRECT_POINTER_MODE": "staged",
    "AOS_DIRECT_POINTER_BATCH": "16",
    "AOS_DIRECT_POINTER_SECONDS": "180",
    "AOS_DIRECT_POINTER_PIPELINES": "16",
    "AOS_DIRECT_POINTER_BYTES": "120",
    "AOS_DIRECT_POINTER_CONTENT_PIPELINES": "0",
    "AOS_DIRECT_QUEUE_PROVIDER_MILLIS": "300",
    "AOS_DIRECT_OVERLOAD_LINK_BYTES_PER_SECOND": str(16 * 1024 * 1024),
}

# What one published pointer includes in each pointer mode.
POINTER_PATHS = {
    "staged": "isolated staging through close and queue verification; no Baseline/Promote/Commit",
    "inline": "full guard publication (accepted runtime, lease, slot, journal, conditional checksum PUT, "
              "signed receipt) in batches; no Native SQL",
}

# Waits and holds of the shared provider pool, plus work done under a slot.
OVERLOAD_PHASES = (
    "provider_foreground_capacity", "provider_metadata_capacity", "provider_bulk_capacity",
    "provider_foreground_hold", "provider_metadata_hold", "provider_bulk_hold",
    "slot_preparation", "stage_manifest", "stage_begin", "provider_response_headers",
)

# Refusal reasons that mean a fixed request window ran out while waiting.
EXPIRY_REASONS = ("permission_expired", "invocation_expired", "logical_expired", "lease_window")


def percentiles(values):
    """Summarizes one sample list as count, median and p95 milliseconds."""
    if not values:
        return None
    values = sorted(values)
    return {"n": len(values), "p50": values[len(values) // 2], "p95": values[int(.95 * (len(values) - 1))]}


def overload_report(root, window_seconds=15):
    """Buckets Worker timings, refusals and client controls into time windows.

    The Worker log has no clock; the driver's one-second ticks anchor each line.
    Returns True when no fixed request window expired during the run.
    """
    log = root / "queue/runtime.private.log"
    summary = json.loads((root / "queue/overload-summary.json").read_text())
    windows = {}
    refusals = {}
    now = 0

    def window(at_millis):
        return windows.setdefault(at_millis // (window_seconds * 1000), {
            "timings": {phase: [] for phase in OVERLOAD_PHASES}, "failedTimings": {}, "refusals": {},
            "controls": {}, "closes": 0, "controlFailures": {}})

    for line in log.read_text(errors="replace").splitlines():
        tick = re.match(r"direct_overload_tick elapsed_millis=(\d+)", line)
        if tick:
            now = int(tick.group(1))
            continue
        timing = re.match(r"direct_stage_timing phase=(\w+) elapsed_millis=(\d+) success=(\w+)", line)
        if timing:
            phase, elapsed, success = timing.groups()
            if success != "true":
                failed = window(now)["failedTimings"]
                failed[phase] = failed.get(phase, 0) + 1
            elif phase in OVERLOAD_PHASES:
                window(now)["timings"][phase].append(int(elapsed))
            continue
        refused = re.match(r"(\w+_refused)((?: (?:phase|reason)=\w+)*)", line)
        if refused:
            key = refused.group(1) + refused.group(2)
            for counts in (window(now)["refusals"], refusals):
                counts[key] = counts.get(key, 0) + 1

    for row in summary["rows"]:
        current = window(row["at"] + row["millis"])
        key = f'{row["publisher"]}.{row["action"]}'
        if not row["ok"]:
            current["controlFailures"][key] = current["controlFailures"].get(key, 0) + 1
            continue
        current["controls"].setdefault(key, []).append(row["millis"])
        if row["action"] == "close":
            current["closes"] += 1

    print(f"Overload profile: {json.dumps({key: value for key, value in summary.items() if key not in ('rows',)})}",
          flush=True)
    report = []
    for index in sorted(windows):
        current = windows[index]
        row = {"t": index * window_seconds, "closesPerSecond": round(current["closes"] / window_seconds, 2)}
        row.update({phase: stats for phase, values in current["timings"].items()
                    if (stats := percentiles(values))})
        for action in ("A.begin", "A.close", "A.chain", "B.begin", "B.close", "B.chain"):
            if stats := percentiles(current["controls"].get(action, [])):
                row["control." + action] = stats
        for name in ("failedTimings", "refusals", "controlFailures"):
            if current[name]:
                row[name] = current[name]
        report.append(row)
        print(json.dumps(row), flush=True)

    rows = summary["rows"]
    expired = {key: count for key, count in refusals.items() if any(reason in key for reason in EXPIRY_REASONS)}
    totals = {
        "closes": sum(row["ok"] and row["action"] == "close" for row in rows),
        "controlFailures": sum(not row["ok"] for row in rows),
        "chains": sum(row["action"] == "chain" for row in rows),
        "chainFailures": sum(row["action"] == "chain" and not row["ok"] for row in rows),
        "refusals": refusals, "expiryRefusals": sum(expired.values()),
        "foregroundWait": percentiles([value for current in windows.values()
                                       for value in current["timings"]["provider_foreground_capacity"]]),
    }
    passed = totals["expiryRefusals"] == 0 and totals["controlFailures"] == 0
    totals["verdict"] = "pass" if passed else (
        "fail: fixed request windows expired under load" if totals["expiryRefusals"] or totals["chainFailures"]
        else "fail: controls refused")
    (root / "overload-report.json").write_text(json.dumps({"windows": report, "totals": totals}, indent=2) + "\n")
    print(json.dumps({"overloadTotals": totals}), flush=True)
    return passed


def pointer_report(root, window_seconds=15):
    """Reports committed pointers per minute, control latency and refusals.

    A staged pointer counts once its close enqueued verification, an inline
    pointer once its batch returned a verified guard receipt for it. Worker
    refusals are bucketed by the driver's one-second log anchors. Returns True
    when no pointer failed and no fixed request window expired.
    """
    summary = json.loads((root / "queue/pointer-summary.json").read_text())
    rows = summary.pop("rows")
    evidence = summary.pop("evidence")
    windows = {}
    refusals = {}
    now = 0

    def window(at_millis):
        return windows.setdefault(at_millis // (window_seconds * 1000), {
            "pointers": 0, "objects": 0, "controls": {}, "failures": {}, "refusals": {}})

    for line in (root / "queue/runtime.private.log").read_text(errors="replace").splitlines():
        tick = re.match(r"direct_overload_tick elapsed_millis=(\d+)", line)
        if tick:
            now = int(tick.group(1))
            continue
        refused = re.match(r"(\w+_refused)((?: (?:phase|reason)=\w+)*)", line)
        if refused:
            key = refused.group(1) + refused.group(2)
            for counts in (window(now)["refusals"], refusals):
                counts[key] = counts.get(key, 0) + 1

    for row in rows:
        current = window(row["at"] + row["millis"])
        key = f'{row["publisher"]}.{row["action"]}'
        if not row["ok"]:
            current["failures"][key] = current["failures"].get(key, 0) + 1
        elif row["action"] == "pointer":
            current["pointers"] += 1
        elif row["action"] == "object":
            current["objects"] += 1
        if row["ok"]:
            current["controls"].setdefault(key, []).append(row["millis"])

    print(f"Pointer profile: {json.dumps(summary)}", flush=True)
    per_minute = 60 / window_seconds
    report = []
    for index in sorted(windows):
        current = windows[index]
        row = {"t": index * window_seconds, "pointersPerMinute": round(current["pointers"] * per_minute, 1)}
        if current["objects"]:
            row["contentObjectsPerMinute"] = round(current["objects"] * per_minute, 1)
        for key in ("P.pointer", "P.close", "P.inline", "B.object"):
            if stats := percentiles(current["controls"].get(key, [])):
                row["control." + key] = stats
        for name in ("failures", "refusals"):
            if current[name]:
                row[name] = current[name]
        report.append(row)
        print(json.dumps(row), flush=True)

    pointers = [row for row in rows if row["action"] == "pointer"]
    committed = sum(row["ok"] for row in pointers)
    expired = {key: count for key, count in refusals.items() if any(reason in key for reason in EXPIRY_REASONS)}
    controls = {}
    for row in rows:
        if row["ok"] and row["publisher"] == "P":
            controls.setdefault(row["action"], []).append(row["millis"])
    codes = {}
    for row in pointers:
        if "code" in row:
            codes[row["code"]] = codes.get(row["code"], 0) + 1
    totals = {
        "mode": summary["mode"],
        "path": POINTER_PATHS[summary["mode"]],
        "batchSize": summary.get("batchSize", 1),
        "committedPointers": committed, "pointerFailures": len(pointers) - committed,
        "pointerRefusalCodes": codes,
        "pointersPerMinute": round(committed * 60 / summary["seconds"], 1),
        # A staged pointer's whole lifecycle; an inline pointer's batch control.
        "pointerLatency": percentiles([row["millis"] for row in pointers if row["ok"]]),
        "contentObjects": sum(row["ok"] and row["action"] == "object" for row in rows),
        "controlLatency": {action: percentiles(values) for action, values in sorted(controls.items())},
        "refusals": refusals, "expiryRefusals": sum(expired.values()),
        # Staged evidence is sampled verification receipts; inline evidence is
        # every batch's provider interval around its guard turns.
        "providerEvidenceSamples": len(evidence), "capacity": summary["capacity"],
        "peakProviderRequests": max((row["peakProviderRequests"] for row in evidence), default=None),
        "verificationWait": percentiles([row["waitMillis"] for row in evidence if "waitMillis" in row]),
        "guardPublish": percentiles([row["publishMillis"] for row in evidence if "publishMillis" in row]),
    }
    passed = totals["expiryRefusals"] == 0 and totals["pointerFailures"] == 0
    totals["verdict"] = "pass" if passed else "fail: pointers refused or fixed request windows expired"
    (root / "pointer-report.json").write_text(json.dumps({"windows": report, "totals": totals}, indent=2) + "\n")
    print(json.dumps({"pointerTotals": totals}), flush=True)
    return passed


def run_phase(label, arguments, root, results, *, environment=None, timeout=180):
    """Bounds a process group and reports only elapsed time and test counts."""
    log = root / (label + ".log")
    started = time.monotonic()
    timed_out = False
    with log.open("xb") as output:
        process = subprocess.Popen(
            arguments, stdout=output, stderr=output,
            env=environment, start_new_session=True,
        )
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            # Rust tests can launch Node and workerd. Terminate every remaining
            # descendant even when the test parent exits before its children.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()

    body = log.read_text(errors="replace")
    no_space = "no space left on device" in body.lower()
    result = {
        "phase": label, "seconds": round(time.monotonic() - started, 2),
        "passed": process.returncode == 0 and not timed_out and not no_space,
        "timedOut": timed_out, "noSpace": no_space,
        "tests": [dict(zip(("passed", "failed", "ignored"), map(int, match)))
                  for match in re.findall(
                      r"test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored", body)],
    }
    results.append(result)
    (root / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(result), flush=True)
    if not result["passed"]:
        raise CheckFailure(label)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scope", nargs="?", choices=("all", "unit", "runtime", "paired", "queue", "stress", "overload",
                                                     "pointers"),
                        default="all")
    parser.add_argument("--timeout", type=int, default=180,
                        help="deadline in seconds for each test phase (default: 180)")
    parser.add_argument("--keep", action="store_true", help="retain private logs on success too")
    args = parser.parse_args()
    if not 1 <= args.timeout <= 600:
        parser.error("--timeout must be between 1 and 600 seconds")

    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupt)
    checkout = Path(os.environ["AOS_DEV_ROOT"]).resolve()
    os.chdir(checkout)
    target = Path(os.environ.get("CARGO_TARGET_DIR", str(checkout / "crates/target"))).resolve()
    if any(target == path or path in target.parents for path in (Path("/run"), Path("/dev/shm"))):
        parser.error("the Cargo target must use disk-backed storage")
    os.environ["CARGO_TARGET_DIR"] = str(target)
    os.environ.setdefault("TOKIO_WORKER_THREADS", "2")
    root = Path(tempfile.mkdtemp(prefix="aos-hub-direct-", dir="/tmp"))
    results = []
    success = False
    started = time.monotonic()
    # Cargo starts in the repository root, so load the workspace's target flags
    # explicitly; --manifest-path alone does not discover crates/.cargo/config.
    cargo = ["cargo", "--config", "crates/.cargo/config.toml", "test", "--manifest-path",
             "crates/Cargo.toml", "--locked", "--offline", "--lib"]
    print("Direct development checks: incremental builds, fresh local state; no fleet qualification.", flush=True)
    try:
        if args.scope in ("all", "unit"):
            run_phase("worker-unit", cargo + ["-p", "aos-hub-worker"], root, results, timeout=args.timeout)
            run_phase("native-direct-unit", cargo + ["-p", "aos-hub-native", "direct_upload::"],
                      root, results, timeout=args.timeout)
            if any(sum(row["passed"] for row in phase["tests"]) == 0 for phase in results):
                raise CheckFailure("a unit test filter selected no tests")

        if args.scope in ("all", "runtime", "paired", "queue", "stress", "overload", "pointers"):
            environment = dict(os.environ)
            # This cheap profile preserves the code and feature set but avoids
            # whole-program release LTO on every edit. Cold dependencies compile
            # once; subsequent runs reuse Cargo's incremental artifacts.
            environment.update(CARGO_PROFILE_DEV_DEBUG="0", CARGO_PROFILE_DEV_OPT_LEVEL="1")
            source = environment["AOS_COPY_WORKER_SOURCE_PATH"]
            environment["AOS_HUB_WORKER_SOURCE_DIGEST"] = hashlib.sha256(source.encode()).hexdigest()
            run_phase("worker-build", ["cargo", "--config", "crates/.cargo/config.toml",
                      "build", "--manifest-path", "crates/Cargo.toml",
                      "--locked", "--offline", "-p", "aos-hub-worker", "--target", "wasm32-unknown-unknown",
                      "--features", "aos-hub-worker/do-e2e"], root, results,
                      environment=environment, timeout=600)
            dist = root / "dist"
            run_phase("worker-bundle", ["node", "tools/dev/hub-direct-bundle.mjs",
                      str(target / "wasm32-unknown-unknown/debug/aos_hub_worker.wasm"), str(dist)],
                      root, results, timeout=args.timeout)

            runtime_environment = dict(os.environ)
            runtime_environment.update(
                AOS_DIRECT_GUARD_E2E_DIST=str(dist), AOS_DIRECT_GUARD_E2E_WORKERD=shutil.which("workerd"),
                AOS_COPY_DIST=str(dist), AOS_COPY_NODE=shutil.which("node"),
                AOS_COPY_WORKERD=shutil.which("workerd"), AOS_COPY_CONNECTED_ROOT=str(root / "connected"),
                AOS_COPY_PROVIDER_SOURCE_DIGEST=environment["AOS_HUB_WORKER_SOURCE_DIGEST"],
                AOS_COPY_TRACE_PROVIDER="1",
                AOS_DIRECT_QUEUE_ROOT=str(root / "queue"),
            )
            if args.scope == "stress":
                runtime_environment.update(
                    AOS_DIRECT_QUEUE_OBJECTS="32", AOS_DIRECT_QUEUE_PROVIDER_MILLIS="50",
                    AOS_DIRECT_QUEUE_BULK_OBJECTS="8",
                    AOS_DIRECT_QUEUE_FOREGROUND_ROUNDS="4", AOS_DIRECT_QUEUE_FOREGROUND_OBJECTS="64",
                    # Match the hybrid fleet's eight object and provider slots;
                    # the queue scope keeps the minimal three-slot pool.
                    AOS_DIRECT_QUEUE_CAPACITY=os.environ.get("AOS_DIRECT_QUEUE_CAPACITY", "8"),
                )
            overload_seconds = 0
            if args.scope == "overload":
                # Explicit environment values override each fleet-shaped default.
                runtime_environment.update({name: os.environ.get(name, value)
                                            for name, value in OVERLOAD_DEFAULTS.items()})
                runtime_environment["AOS_DIRECT_QUEUE_PROFILE"] = "overload"
                overload_seconds = int(runtime_environment["AOS_DIRECT_OVERLOAD_SECONDS"])
                runtime_environment["AOS_DIRECT_QUEUE_DEADLINE_SECONDS"] = str(overload_seconds + 120)
            if args.scope == "pointers":
                runtime_environment.update({name: os.environ.get(name, value)
                                            for name, value in POINTER_DEFAULTS.items()})
                if runtime_environment["AOS_DIRECT_POINTER_MODE"] not in POINTER_PATHS:
                    parser.error("AOS_DIRECT_POINTER_MODE must be staged or inline")
                runtime_environment["AOS_DIRECT_QUEUE_PROFILE"] = "pointers"
                # Verification evidence of sampled pointers is read after the window.
                overload_seconds = int(runtime_environment["AOS_DIRECT_POINTER_SECONDS"]) + 120
                runtime_environment["AOS_DIRECT_QUEUE_DEADLINE_SECONDS"] = str(overload_seconds + 120)
            if args.scope not in ("queue", "stress", "overload", "pointers"):
                run_phase("guard-restarts", ["node", "pkgs/tools/aos-hub-direct-guard-e2e.mjs", str(root / "guards")],
                          root, results, environment=runtime_environment, timeout=args.timeout)
            connected = ("actual_cross_binding_copy_and_cold_terminal_replay" if args.scope == "paired"
                         else "actual_native_copy_guard_issuer_and_cold_terminal_replay")
            connected_cargo = cargo
            if args.scope in ("queue", "stress", "overload", "pointers"):
                connected = "actual_signed_uploads_drain_verification_queues"
                connected_cargo = [argument for argument in cargo if argument != "--lib"]
                connected_cargo += ["--bin", "aos-hub-authority-bootstrap"]
                run_phase("queue-test-build", connected_cargo + ["-p", "aos-hub-native", "--no-run"],
                          root, results, environment=runtime_environment, timeout=600)
            run_phase("native-worker-provider", connected_cargo + ["-p", "aos-hub-native",
                      connected, "--", "--ignored", "--test-threads=1"],
                      root, results, environment=runtime_environment,
                      timeout=max(args.timeout, overload_seconds + 180))
            # An ignored/misspelled filter must never silently produce a pass.
            if sum(row["passed"] for row in results[-1]["tests"]) != 1:
                raise CheckFailure("connected integration test did not run exactly once")
            provider_timings(root)
            if args.scope == "overload" and not overload_report(root):
                raise CheckFailure("overload: fixed request windows expired")
            if args.scope == "pointers" and not pointer_report(root):
                raise CheckFailure("pointers: pointers refused or fixed request windows expired")
            queue_summary = root / "queue/queue-summary.json"
            if queue_summary.exists():
                summary = json.loads(queue_summary.read_text())
                rows = summary.pop("rows")
                for name in ("waitMillis", "activeMillis"):
                    values = sorted(row[name] for row in rows)
                    summary[name] = {"median": statistics.median(values), "maximum": values[-1]}
                summary["maximumProviderRequests"] = max(row["peakProviderRequests"] for row in rows)
                # The fixture summary contains only counts, elapsed times and
                # development scope; signed requests stay in private logs.
                print(json.dumps({"controlledQueue": summary}), flush=True)

        success = True
        print(f"Direct development checks passed in {time.monotonic() - started:.1f}s.", flush=True)
    except CheckFailure as failure:
        print(f"Direct check failed: {failure}. Private logs: {root}", flush=True)
        return 1
    except BaseException:
        print(f"Direct checks interrupted; private logs: {root}", flush=True)
        raise
    finally:
        if success and not args.keep:
            shutil.rmtree(root)
        elif success:
            print(f"Private logs: {root}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
