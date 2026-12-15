"""Guest-side live image oracles, deadline controls, and conflict injectors."""

from __future__ import annotations

import json
import shlex
from typing import Any

from _native_image_common import build_b64_python_launcher, run_guest_python


OBSERVE_IMAGE_PROGRAM = r'''
import hashlib, json, re
from pathlib import Path
import sys
request = json.loads(sys.argv[1])
root = Path('/boot')
profile = Path('/var/lib/profiles/image')
def firmware(name):
    matches = list(Path('/sys/firmware/efi/efivars').glob(name + '-*'))
    if not matches:
        return None
    if len(matches) != 1:
        raise RuntimeError('firmware selection repeated')
    data = matches[0].read_bytes()
    if len(data) > 16384 or len(data) < 4:
        raise RuntimeError('firmware selection exceeds bound')
    return data[4:].decode('utf-16-le').rstrip('\x00')
# Exact UKI source bytes are observed without trusting receipt claims about them.
state = json.loads(Path('/var/lib/profiles/image/state.json').read_text())
records = [row for row in state['generations'] if row['toplevel'] == request['candidate'] ]
owners = []
uki = None
if len(records) > 1:
    raise RuntimeError('ambiguous candidate slot ownership')
if records:
    evidence = records[0]['boot_provider_state']['evidence']
    relative = evidence.get('uki-source-path', evidence['installed-entry'])
    if re.fullmatch(r'candidates/[1-9][0-9]*/candidate\.efi', relative):
        source = profile / relative
    elif re.fullmatch(r'EFI/Linux/[^/\x00]+\.efi', relative):
        source = root / relative
    else:
        raise RuntimeError('physical candidate source escaped its owned namespace')
    if source.is_symlink():
        raise RuntimeError('physical candidate payload is a foreign symlink')
    if not source.is_file():
        entry = evidence['installed-entry'].rsplit('/', 1)[-1]
        stable = re.sub(r'\+[0-9]+(?:-[0-9]+)?(?=\.efi$)', '', entry)
        pattern = re.escape(stable[:-4]) + r'(?:\+[0-9]+(?:-[0-9]+)?)?\.efi'
        matches = [path for path in (root / 'EFI/Linux').iterdir() if re.fullmatch(pattern, path.name)]
        if len(matches) > 1:
            raise RuntimeError('ambiguous physical candidate payload')
        if matches:
            source = matches[0]
    if source.is_symlink():
        raise RuntimeError('physical candidate entry is a foreign symlink')
    if source.is_file():
        owners = ['physical-slot:' + evidence['slot']]
        uki = hashlib.sha256(source.read_bytes()).hexdigest()
foreign = Path('/var/lib/aos/native-image-flight-foreign')
metadata = foreign.stat()
print(json.dumps({'selected': {
    'owners': owners, 'uki': uki,
    'running': str(Path('/run/current-system').readlink()),
    'preferred': firmware('LoaderEntryPreferred')},
    'foreign': {'digest': hashlib.sha256(foreign.read_bytes()).hexdigest(),
                'mode': metadata.st_mode & 0o7777, 'uid': metadata.st_uid, 'gid': metadata.st_gid}}))
'''

SUSPEND_HANDLER_PROGRAM = r'''
import json, os, signal, sys, time
from pathlib import Path
request = json.loads(sys.argv[1])
expected = Path(request['executable']).resolve(strict=True)
def child_of(pid):
    seen = set()
    while pid > 1 and pid not in seen:
        seen.add(pid)
        if pid == request['manager']:
            return True
        status = Path('/proc') / str(pid) / 'status'
        fields = dict(line.split(':', 1) for line in status.read_text().splitlines() if ':' in line)
        pid = int(fields['PPid'].strip())
    return False
end = time.monotonic() + 15
while time.monotonic() < end:
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            pid = int(entry.name)
            if (entry / 'exe').resolve(strict=True) == expected and child_of(pid):
                os.kill(pid, signal.SIGSTOP)
                Path(request['receipt']).write_text(json.dumps({'process': pid, 'executable': str(expected)}))
                raise SystemExit(0)
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
    time.sleep(0.0001)
raise RuntimeError('selected admitted handler was never suspended')
'''

INJECT_CONFLICT_PROGRAM = r'''
import json, os, re, stat, sys
from pathlib import Path
request = json.loads(sys.argv[1])
root = Path('/boot')
profile = Path('/var/lib/profiles/image')
paths = []
for manifest in (profile / 'rollout-retention').glob('*/manifest.json'):
    if manifest.is_symlink() or not manifest.is_file():
        raise RuntimeError('retained manifest is not regular')
    contents = manifest.read_bytes()
    if len(contents) > 1048576:
        raise RuntimeError('retained manifest exceeds bound')
    value = json.loads(contents)
    if (value['candidate'], value['predecessor']) == (request['pair']['candidate']['boot-artifact-contract'], request['pair']['predecessor']['boot-artifact-contract']):
        paths.append(manifest.parent / 'candidate.efi')
if len(paths) > 1:
    raise RuntimeError('case has ambiguous physical retention leases')
if not paths:
    state = json.loads(Path('/var/lib/profiles/image/state.json').read_text())
    rows = [record for record in state['generations'] if record['toplevel'] == request['owned']]
    if len(rows) != 1:
        raise RuntimeError('owned image record is ambiguous')
    evidence = rows[0]['boot_provider_state']['evidence']
    relative = evidence.get('uki-source-path', evidence['installed-entry'])
    if re.fullmatch(r'candidates/[1-9][0-9]*/candidate\.efi', relative):
        path = profile / relative
    elif re.fullmatch(r'EFI/Linux/[^/\x00]+\.efi', relative):
        path = root / relative
    else:
        raise RuntimeError('owned conflict escaped its image namespace')
    paths.append(path)
path = paths[0]
if path.exists() and (path.is_symlink() or not stat.S_ISREG(path.stat().st_mode)):
    raise RuntimeError('owned conflict target is not regular')
path.parent.mkdir(parents=True, exist_ok=True)
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
os.write(fd, b'controlled foreign physical payload\n')
os.fsync(fd)
os.close(fd)
print(json.dumps({'path': str(path)}))
'''


def observe_image_guest(runtime: Any, python: str, candidate_top: str) -> dict[str, Any]:
    """Reads live firmware/UKI bytes and a foreign file independently in the guest."""
    return run_guest_python(
        runtime, python, OBSERVE_IMAGE_PROGRAM, "<image-live-oracle>", {"candidate": candidate_top}
    )


def suspend_dispatched_handler(
    runtime: Any, systemctl: str, systemd_run: str, python: str, root: str, flight: Any, node: dict[str, Any]
) -> None:
    """Blocks only the exact child of the controlled manager for a real deadline."""
    manager = int(
        runtime.succeed(f"{systemctl} show --property=MainPID --value {shlex.quote(flight.unit)}").strip()
    )
    if manager <= 0:
        raise RuntimeError("deadline manager is not running")
    request = {
        "manager": manager,
        "executable": node["handler"]["executable"],
        "receipt": root + "/deadline-substrate.json",
    }
    launcher = build_b64_python_launcher(SUSPEND_HANDLER_PROGRAM, "<image-handler-deadline>")
    runtime.succeed(
        f"{systemd_run} --quiet --unit={shlex.quote(flight.unit + '-deadline-control')} "
        f"--property=Type=exec {python} -c {shlex.quote(launcher)} {shlex.quote(json.dumps(request))}"
    )


def inject_owned_conflict(
    runtime: Any,
    mount: str,
    python: str,
    owned_top: str,
    node: dict[str, Any],
    after_result: bool = False,
) -> None:
    """Alters only case-bound mutable image bytes, leaving the signed index intact."""
    request = {"pair": node["input"]["rollout"], "owned": owned_top, "after_result": after_result}
    runtime.succeed(f"{mount} -o remount,rw /boot")
    try:
        run_guest_python(runtime, python, INJECT_CONFLICT_PROGRAM, "<image-owned-conflict>", request)
    finally:
        runtime.succeed(f"{mount} -o remount,ro /boot")


def observe_dependent_guest(runtime: Any, systemctl: str, python: str, remove: bool) -> dict[str, Any]:
    """Reads the actual reverse-order directory or forward-order systemd unit."""
    if remove:
        program = (
            "import json;from pathlib import Path;"
            "p=Path('/var/lib/aos-native-image-prerequisite');s=p.stat();"
            "print(json.dumps({'present':p.is_dir(),'mode':s.st_mode&0o7777,"
            "'uid':s.st_uid,'gid':s.st_gid,'entries':sorted(x.name for x in p.iterdir())}))"
        )
        return json.loads(runtime.succeed(f"{python} -c {shlex.quote(program)}"))
    output = runtime.succeed(
        f"{systemctl} show image-qualification-dependent.service --property=LoadState,ActiveState,MainPID"
    )
    return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)


def select_image_effect(
    graph: dict[str, Any],
    cell: dict[str, Any],
    adapter: dict[str, Any],
    expected_images: dict[str, tuple[str, str, str]],
) -> tuple[str, dict[str, Any]]:
    """Requires the exact operation, handler and image tuple in the signed carrier."""
    ability = cell["operation"]["ability"]
    matches = [
        (effect, node)
        for effect, node in graph["nodes"].items()
        if node["identity"][-3:-1] == [ability, "ensure"] and node["handler"] == adapter["handler"]
    ]
    if len(matches) != 1:
        raise RuntimeError("image matrix has no unique selected native effect")
    effect, node = matches[0]
    pair = node["input"]["rollout"]
    for role, expected in expected_images.items():
        actual = pair[role]
        if (actual["toplevel"], actual["executor"], actual["boot-artifact-contract"]) != expected:
            raise RuntimeError("selected image tuple belongs to another physical fixture")
    return effect, node


def select_image_dependency(graph: dict[str, Any], effect: str, remove: bool) -> str:
    """Requires the real edge supplied by the fixture's native managers."""
    nodes = graph["nodes"]
    if remove:
        matches = [
            candidate
            for candidate in nodes[effect]["dependencies"]
            if nodes[candidate]["identity"][-3:] == ["filesystem", "directory", "native-image-prerequisite"]
        ]
    else:
        matches = [
            candidate
            for candidate, node in nodes.items()
            if effect in node["dependencies"] and node["identity"][-1] == "image-qualification-dependent"
        ]
    if len(matches) != 1:
        raise RuntimeError("image fixture lacks its exact action-specific dependency barrier")
    return matches[0]
