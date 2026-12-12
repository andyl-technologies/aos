"""Shared Bazel JSON execution-log event-stream loader for test verifiers."""

from __future__ import annotations

import json
from pathlib import Path


def load_events(path: Path) -> list[dict]:
    """Reads Bazel's stream of successive JSON execution records from a file."""
    text = path.read_text()
    decoder = json.JSONDecoder()
    events: list[dict] = []
    while text.strip():
        text = text.lstrip()
        event, length = decoder.raw_decode(text)
        events.append(event)
        text = text[length:]
    return events


def execution_events(build: Path) -> list[dict]:
    """Reads `evidence/execution.json` from a Bazel build output directory."""
    return load_events(build / "evidence/execution.json")
