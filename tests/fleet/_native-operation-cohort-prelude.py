# Native operation cohort prelude extracted from tests/fleet/_native-operation-cohort.nix.
# Embedded via builtins.readFile after fixture.testPrelude and tool/path exports.

import sys
import types
from pathlib import Path

AOS = runtime.guest_tool("aos")
APM = runtime.guest_tool("apm")
SELECTED_EVALUATION_GRAPH = json.loads(runtime.succeed(
    f"{AOS} ability inspect {shlex.quote(SELECTED_EVALUATION_BUNDLE + '/transaction.json')} --format json"
))["graph"]
MATRIX_SPEC = json.loads(Path(MATRIX_SPEC_PATH).read_text())
COHORT_CELLS = json.loads(Path(COHORT_CELLS_PATH).read_text())
EXECUTION_CELLS = globals().get("NATIVE_EXECUTION_CELLS", COHORT_CELLS)
if not EXECUTION_CELLS or not set(EXECUTION_CELLS).issubset(COHORT_CELLS):
    raise RuntimeError("native execution selection is outside the closed cohort")
COHORT_CELLS = EXECUTION_CELLS

NATIVE_EVIDENCE_MODEL = types.ModuleType("_native_activation_evidence_model")
sys.modules[NATIVE_EVIDENCE_MODEL.__name__] = NATIVE_EVIDENCE_MODEL
exec(compile(NATIVE_ACTIVATION_EVIDENCE_MODEL_SOURCE,
    "_native_activation_evidence_model.py", "exec"), NATIVE_EVIDENCE_MODEL.__dict__)
NATIVE_EVIDENCE = types.ModuleType("native_activation_evidence")
sys.modules[NATIVE_EVIDENCE.__name__] = NATIVE_EVIDENCE
exec(compile(NATIVE_ACTIVATION_EVIDENCE_SOURCE,
    "native-activation-evidence.py", "exec"), NATIVE_EVIDENCE.__dict__)
NATIVE_FLIGHT = types.ModuleType("native_activation_flight")
sys.modules[NATIVE_FLIGHT.__name__] = NATIVE_FLIGHT
NATIVE_FLIGHT.__dict__.update({key: value for key, value in globals().items() if not key.startswith("__")})
exec(compile(NATIVE_ACTIVATION_FLIGHT_SOURCE,
    "native-activation-flight.py", "exec"), NATIVE_FLIGHT.__dict__)
NATIVE_FLIGHTS_COMMON = types.ModuleType("_native_reference_flights_common")
sys.modules[NATIVE_FLIGHTS_COMMON.__name__] = NATIVE_FLIGHTS_COMMON
exec(compile(NATIVE_REFERENCE_FLIGHTS_COMMON_SOURCE,
    "_native_reference_flights_common.py", "exec"), NATIVE_FLIGHTS_COMMON.__dict__)
NATIVE_BUILDER = NATIVE_EVIDENCE.NativeEvidence(MATRIX_SPEC, COHORT_CELLS)

NATIVE_RUNTIME_AUDITS = {}
for audit, binary in (("admission", "aos-ability-authority-audit"),
                      ("recovery", "aos-ability-interruption-audit")):
    output = f"/var/lib/aos/native-runtime-audit-{audit}.json"
    state = f"/var/lib/aos/native-runtime-audit-{audit}-state"
    runtime.succeed(f"{runtime.guest_tool(binary)} --output {output} --state-directory {state}")
    NATIVE_RUNTIME_AUDITS[audit] = json.loads(runtime.succeed(f"{COREUTILS}/cat {output}"))
