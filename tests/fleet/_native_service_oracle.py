"""Source-backed guest observation scripts for native service and account flights.

These programs run inside the resource-owning guest and read systemd, procfs,
account databases, and protected dependency barrier markers directly rather
than trusting private handler receipts.
"""

ORACLE_SOURCE = r'''
import hashlib
import json
from pathlib import Path
import subprocess
import stat
import sys

request = json.loads(sys.argv[1])


def account(database, name):
    rows = [line.split(":") for line in Path("/etc/" + database).read_text().splitlines()
            if line.split(":", 1)[0] == name]
    if len(rows) > 1:
        raise RuntimeError("duplicate account database identity")
    return rows[0] if rows else None


def service(name, raw=False):
    unit = name + ".service"
    result = subprocess.run([request["systemctl"], "show", unit,
        "--property=Id,LoadState,ActiveState,MainPID,ExecMainPID,InvocationID,FragmentPath,ControlGroup"],
        check=False, capture_output=True, text=True)
    properties = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if result.returncode and properties.get("LoadState") != "not-found":
        raise RuntimeError("systemd unit observation failed")
    if not {"LoadState", "ActiveState", "MainPID"}.issubset(properties):
        raise RuntimeError("incomplete systemd unit observation")
    fragment = Path("/etc/systemd/system") / unit
    if fragment.is_symlink():
        raise RuntimeError("selected manager unit is an unexpected symbolic link")
    exists = fragment.is_file()
    metadata = fragment.stat() if exists else None
    unit_metadata = {"uid": metadata.st_uid, "gid": metadata.st_gid,
                     "mode": stat.S_IMODE(metadata.st_mode)} if metadata else None
    digest = hashlib.sha256(fragment.read_bytes()).hexdigest() if exists else None
    pid = int(properties.get("MainPID", "0"))
    if not pid and properties.get("ActiveState") == "activating":
        pid = int(properties.get("ExecMainPID", "0"))
    command = []
    processes = []
    if pid:
        command = Path(f"/proc/{pid}/cmdline").read_bytes().rstrip(b"\0").decode().split("\0")
        cgroup = properties.get("ControlGroup", "")
        if not cgroup.startswith("/") or ".." in Path(cgroup).parts:
            raise RuntimeError("invalid observed service cgroup")
        processes = sorted(int(value) for value in (Path("/sys/fs/cgroup") / cgroup.lstrip("/") / "cgroup.procs").read_text().split())
        if pid not in processes:
            raise RuntimeError("main process is absent from its real cgroup")
    marker_name = {"native-service-foreign": "foreign", "native-service-qualification": "selected",
                   "native-service-deadline": "deadline", "native-service-deadline-remove": "deadline-remove"}[name]
    marker = Path(request["root"]) / (marker_name + ".invocations")
    invocations = marker.read_text().splitlines() if marker.exists() else []
    if any(line != "invoked" for line in invocations):
        raise RuntimeError("unexpected process-owned invocation marker")
    value = {"owners": ["systemd:" + unit] if exists else [],
             "unitPresent": exists, "unitDigest": digest, "unitMetadata": unit_metadata,
             "active": properties.get("ActiveState") == "active",
             "command": command, "processCount": len(processes),
             "invocations": len(invocations)}
    if name == "native-service-deadline-remove":
        stop_marker = Path(request["root"]) / "deadline-stop.invocations"
        stop_lines = stop_marker.read_text().splitlines() if stop_marker.exists() else []
        if any(line != "invoked" for line in stop_lines):
            raise RuntimeError("unexpected stop command invocation marker")
        value["stopInvocations"] = len(stop_lines)
    if raw:
        value.update(properties=properties, processes=processes)
    return value


def account_mount():
    path = "/etc/group"
    records = []

    def decode(value):
        for escaped, literal in ((r"\040", " "), (r"\011", "\t"), (r"\012", "\n"), (r"\134", "\\")):
            value = value.replace(escaped, literal)
        return value

    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        before, separator, after = line.partition(" - ")
        fields, filesystem = before.split(), after.split()
        if not separator or len(fields) < 6 or len(filesystem) < 3:
            raise RuntimeError("invalid live mount information")
        if decode(fields[4]) == path:
            records.append((fields, filesystem))
    if not records:
        return None
    if len(records) != 1:
        raise RuntimeError("ambiguous account database mount")
    fields, filesystem = records[0]
    options = sorted(fields[5].split(","))
    if "ro" not in options or "rw" in options:
        raise RuntimeError("account database is not protected by its read-only mount")
    return {"kind": "read-only-account-database", "path": path,
            "mountId": int(fields[0]), "device": fields[2], "root": decode(fields[3]),
            "mountPoint": decode(fields[4]), "options": options,
            "filesystem": filesystem[0], "source": decode(filesystem[1]),
            "superOptions": sorted(filesystem[2].split(",")),
            "contentSha256": "sha256:" + hashlib.sha256(Path(path).read_bytes()).hexdigest()}


def selected():
    operation = request["operation"]
    if operation == "realize":
        return service(request.get("service", "native-service-qualification"))
    if operation == "group":
        row = account("group", "aos-nq-selected")
        return {"owners": ["group:" + row[0]] if row else [], "row": row}
    if operation == "principal":
        row = account("passwd", "aos-nq-selected")
        return {"owners": ["principal:" + row[0]] if row else [], "row": row}
    if operation == "membership":
        row = account("group", "aos-nq-members")
        if row is None:
            raise RuntimeError("membership group disappeared")
        members = sorted(filter(None, row[3].split(",")))
        granted = "aos-nq-member" in members
        value = {"owners": ["membership:aos-nq-members:aos-nq-member"] if granted else [],
                 "granted": granted, "members": members}
        if request.get("accountMount"):
            value["precondition"] = account_mount()
        return value
    raise RuntimeError("unsupported live account observation")


foreign_members = account("group", "aos-nq-members")
if foreign_members is None or "aos-nq-foreign" not in foreign_members[3].split(","):
    raise RuntimeError("foreign membership disappeared")
print(json.dumps({"selected": selected(), "foreign": {
    "service": service("native-service-foreign", raw=True),
    "group": account("group", "aos-nq-foreign"),
    "principal": account("passwd", "aos-nq-foreign"),
    "membership": "aos-nq-foreign" in foreign_members[3].split(","),
    # Membership owns a pair, not its upstream group or principal. Preserve
    # those actual row identities while allowing the selected pair to change.
    "membershipGroupIdentity": foreign_members[:3],
    "membershipPrincipal": account("passwd", "aos-nq-member"),
}}, sort_keys=True))
'''


MARKER_ORACLE_SOURCE = r'''import hashlib
import json
import os
import stat
import sys
from pathlib import Path

name = sys.argv[1]
root = Path('/var/lib/aos/native-dependency-barrier')
if root.exists():
    directory = root.lstat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or stat.S_IMODE(directory.st_mode) != 0o700:
        raise RuntimeError('marker directory is not an independent protected substrate')


def marker(name):
    path = root / name
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return {"owners": [], "exists": False}
    with os.fdopen(descriptor, 'rb') as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != 0o600:
            raise RuntimeError('marker is not a protected physical claim')
        contents = source.read(16385)
    if len(contents) > 16384:
        raise RuntimeError('marker claim exceeds its bound')
    claim = json.loads(contents)
    if set(claim) != {'effect','revision'} or any(not isinstance(value,str) or not value for value in claim.values()):
        raise RuntimeError('invalid physical marker claim')
    return {"owners": [claim['effect']], "exists": True, "claim": claim,
            "inode": metadata.st_ino, "device": metadata.st_dev,
            "digest": 'sha256:' + hashlib.sha256(contents).hexdigest()}


print(json.dumps({'selected':marker(name),'foreign':marker('foreign-marker')},sort_keys=True))
'''
