"""Initrd ability ownership handoff barrier fail-closed negative test."""

import time
from pathlib import Path

serial_log = Path(target.serial_log_path)
deadline = time.monotonic() + 60
transcript = ""
tamper_marker = (
    "aos-ability-journal-tamper: corrupted completed journal"
)
rejection_marker = "header digest mismatch"
barrier_failure_marker = (
    "Failed to start Authenticate released initrd ability ownership"
)
failure_markers = (
    tamper_marker,
    rejection_marker,
    barrier_failure_marker,
)

while time.monotonic() < deadline:
    if serial_log.exists():
        transcript = serial_log.read_text(errors="replace")
        if all(marker in transcript for marker in failure_markers):
            break
    time.sleep(1)

for marker in failure_markers:
    assert marker in transcript, transcript[-8000:]

grace_deadline = time.monotonic() + 10
while time.monotonic() < grace_deadline:
    transcript = serial_log.read_text(errors="replace")
    time.sleep(0.5)

assert "Switching root" not in transcript, transcript[-8000:]
assert "target login:" not in transcript, transcript[-8000:]
