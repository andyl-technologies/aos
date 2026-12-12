"""Shared helpers for native reference domain flight runners."""

import base64
import hashlib
import json
import shlex


def cell_slug(cell):
    """Returns a deterministic 20-hex identifier derived from a matrix cell ID."""
    return hashlib.sha256(cell["id"].encode()).hexdigest()[:20]


def content_digest(value):
    """Returns the canonical sha256 digest of a JSON-serializable payload."""
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def run_guest_oracle(runtime, python, oracle_source, label, request):
    """Executes a source-backed oracle inside the resource-owning guest."""
    encoded = base64.b64encode(oracle_source.encode()).decode()
    launcher = (
        "import base64;exec(compile(base64.b64decode("
        + repr(encoded)
        + "),"
        + repr(label)
        + ",'exec'))"
    )
    return json.loads(
        runtime.succeed(
            f"{python} -c {shlex.quote(launcher)} {shlex.quote(json.dumps(request))}"
        )
    )


def select_unique_effect(graph, predicate, error_message):
    """Selects the unique graph effect matching predicate, failing closed otherwise."""
    matches = [effect for effect, node in graph["nodes"].items() if predicate(node)]
    if len(matches) != 1:
        raise RuntimeError(error_message)
    return matches[0]
