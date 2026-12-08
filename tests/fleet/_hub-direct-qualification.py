"""Retain actual protected prequalification dispatches on the Worker operator.

The existing source-built Node driver signs controls, streams real provider
uploads and observes genuine queue jobs. This wrapper supplies private fixture
files and retains its original evidence. It does not sign acceptance or settle
unknown effects, and its isolated jobs do not prove the final registry workload.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import textwrap


def direct_bulk_class_limit(maximum):
    """Mirror the Worker's bounded bulk share of one verification object pool.

    Bulk work may hold at most half of the pool, rounded up, and never its
    final slot. Pools of two and three keep their previous all-but-one limit.
    """
    if type(maximum) is not int or not 2 <= maximum <= 32:
        raise ValueError("direct parallel object bound is outside the qualified range")
    return maximum - max(1, maximum // 2)


def direct_qualification_original_counts(maximum_parallel_objects):
    """Select the bulk and metadata originals one qualification run needs.

    Every bulk slot holds one original during mixed admission, and one more
    bulk original verifies afterwards. One metadata original is admitted under
    that held bulk load; the rest fill the whole object pool in one batch.
    """
    bulk = direct_bulk_class_limit(maximum_parallel_objects)
    return {"bulk": bulk + 1, "metadata": maximum_parallel_objects + 1, "heldBulk": bulk}


DIRECT_QUALIFICATION_BULK_BYTES = 128 * 1024 ** 2
DIRECT_QUALIFICATION_BULK_MIB = DIRECT_QUALIFICATION_BULK_BYTES // (1024 * 1024)


def prepare_direct_qualification_bulk(worker, python, directory, count=3):
    """Create distinct disk-backed 64 MiB originals on Worker."""
    if type(count) is not int or not 1 <= count <= 16:
        raise ValueError("bulk qualification original count is outside its bound")
    originals = json.loads(private_guest_command(worker, textwrap.dedent(f"""
        {shlex.quote(python)} - <<'QUALIFICATION_BULK_ORIGINALS'
        import hashlib, json, os
        from pathlib import Path

        root = Path({directory!r})
        if not root.is_absolute():
            raise ValueError('bulk originals require an absolute private directory')
        root.mkdir(mode=0o700, parents=True, exist_ok=False)
        originals = []
        for number in range({count}):
            path = root / ('bulk-' + str(number) + '.bin')
            block = bytes([number + 1]) * 1048576
            digest = hashlib.sha256()
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, 'wb') as output:
                for _ in range({DIRECT_QUALIFICATION_BULK_MIB}):
                    output.write(block)
                    digest.update(block)
                output.flush()
                os.fsync(output.fileno())
            originals.append({{'file': str(path), 'metadata': False,
                'byte_size': path.stat().st_size, 'sha256': digest.hexdigest()}})
        print(json.dumps(originals))
        QUALIFICATION_BULK_ORIGINALS
    """), timeout=600))
    if (
        len(originals) != count or len({item["sha256"] for item in originals}) != count
        or any(item["metadata"] is not False or item["byte_size"] != DIRECT_QUALIFICATION_BULK_BYTES
               or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
               for item in originals)
    ):
        raise ValueError("actual bulk originals differ from the selected qualification size")
    return originals


def qualification_retention_directory(run_id, retention_label=None):
    """Select only the existing private host directory for this exact original."""
    if (not isinstance(run_id, str) or re.fullmatch(r"[0-9a-f]{64}", run_id) is None
            or retention_label is not None and (not isinstance(retention_label, str)
                or re.fullmatch(r"[a-z][a-z0-9-]{0,47}", retention_label) is None)):
        raise ValueError("qualification retention original or label differs")
    name = run_id if retention_label is None else run_id + "-" + retention_label
    return Path("external-direct-prequalification") / name


def retain_direct_qualification_process(receipt, retention_label=None):
    """Persist the actual child outcome before any potentially partial export."""
    root = qualification_retention_directory(receipt["runId"], retention_label)
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    descriptor = os.open(root / "fleet-process.json",
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as output:
        json.dump(receipt, output, sort_keys=True, separators=(",", ":"))
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    # The receipt and its directory entry must survive interrupted copying.
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return root


def retain_direct_qualification_output_report(directory, observation):
    """Make per-stream unknown outcomes durable before the larger JSON export."""
    descriptor = os.open(directory / "fleet-invocation-output.json",
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as output:
        json.dump(observation, output, sort_keys=True, separators=(",", ":"))
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def qualification_guest_inventory(worker, python, guest_directory, run_id):
    """Observe all bounded JSON files through one stable private directory."""
    encoded = direct_guest_python(worker, python, r"""
        import hashlib, os, re, stat

        descriptor = os.open(selected['directory'], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            root = os.fstat(descriptor)
            if root.st_uid != os.geteuid() or stat.S_IMODE(root.st_mode) != 0o700:
                raise ValueError('qualification evidence directory custody refused')
            names = sorted(os.listdir(descriptor))
            if len(names) > 50000:
                raise ValueError('qualification evidence inventory exceeds bounds')
            files = []
            for name in names:
                if re.fullmatch(r'[a-z0-9][a-z0-9-]{0,127}\.json', name) is None:
                    raise ValueError('qualification evidence filename refused')
                file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
                with os.fdopen(file, 'rb') as source:
                    before = os.fstat(source.fileno())
                    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                            or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                            or before.st_size > 4194304):
                        raise ValueError('qualification evidence custody refused')
                    body = source.read(4194305)
                    after = os.fstat(source.fileno())
                path = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
                if len(body) != before.st_size or any(getattr(before, field) != getattr(after, field)
                        or getattr(before, field) != getattr(path, field) for field in fields):
                    raise ValueError('qualification evidence changed during inventory')
                files.append({'name': name, 'sha256': hashlib.sha256(body).hexdigest(), 'byteSize': len(body)})
            after = os.fstat(descriptor)
            path = os.stat(selected['directory'], follow_symlinks=False)
            if (names != sorted(os.listdir(descriptor)) or (root.st_dev, root.st_ino) != (path.st_dev, path.st_ino)
                    or (root.st_mtime_ns, root.st_ctime_ns) != (after.st_mtime_ns, after.st_ctime_ns)):
                raise ValueError('qualification evidence directory changed during inventory')
            print(json.dumps({'version': 1, 'runId': selected['runId'], 'files': files,
                'rootIdentity': {'device': root.st_dev, 'inode': root.st_ino, 'ownerUid': root.st_uid},
                'scope': 'post-process filesystem observation; not a driver completion claim'}))
        finally:
            os.close(descriptor)
    """, {"directory": guest_directory, "runId": run_id}, timeout=60).encode()
    if len(encoded) > 14 * 1024 * 1024:
        raise ValueError("qualification inventory transport exceeds bound")
    inventory = json.loads(encoded)
    if (set(inventory) != {"version", "runId", "files", "rootIdentity", "scope"}
            or inventory["version"] != 1 or inventory["runId"] != run_id
            or not isinstance(inventory["files"], list) or len(inventory["files"]) > 50000
            or not isinstance(inventory["rootIdentity"], dict)
            or set(inventory["rootIdentity"]) != {"device", "inode", "ownerUid"}
            or any(type(value) is not int or value < 0 for value in inventory["rootIdentity"].values())):
        raise ValueError("qualification observed inventory differs")
    names = set()
    for item in inventory["files"]:
        if (not isinstance(item, dict) or set(item) != {"name", "sha256", "byteSize"}
                or not isinstance(item["name"], str)
                or re.fullmatch(r"[a-z0-9][a-z0-9-]{0,127}\.json", item["name"]) is None
                or item["name"] in names or not isinstance(item["sha256"], str)
                or re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is None
                or type(item["byteSize"]) is not int or not 0 <= item["byteSize"] <= 4194304):
            raise ValueError("qualification inventory contains an invalid file original")
        names.add(item["name"])
    return inventory, encoded


def qualification_file_batches(files):
    """Pack whole files within both transport and count ceilings."""
    batch = []
    size = 0
    for item in files:
        if batch and (len(batch) == 64 or size + item["byteSize"] > 8 * 1024 * 1024):
            yield batch
            batch, size = [], 0
        batch.append(item)
        size += item["byteSize"]
    if batch:
        yield batch


def qualification_read_batch(worker, python, guest_directory, inventory, files):
    """Export exact inventory-selected bytes with bounded private transport."""
    encoded = direct_guest_python(worker, python, r"""
        import base64, hashlib, os, re, stat

        files = selected['files']
        if (not isinstance(files, list) or not 1 <= len(files) <= 64
                or sum(item['byteSize'] for item in files) > 8388608):
            raise ValueError('qualification export batch exceeds bounds')
        descriptor = os.open(selected['directory'], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            root = os.fstat(descriptor)
            identity = {'device': root.st_dev, 'inode': root.st_ino, 'ownerUid': root.st_uid}
            if (identity != selected['rootIdentity'] or root.st_uid != os.geteuid()
                    or stat.S_IMODE(root.st_mode) != 0o700):
                raise ValueError('qualification export directory differs')
            exported = []
            names = set()
            for item in files:
                name = item['name']
                if (re.fullmatch(r'[a-z0-9][a-z0-9-]{0,127}\.json', name) is None
                        or name in names or not 0 <= item['byteSize'] <= 4194304):
                    raise ValueError('qualification export filename or bound refused')
                names.add(name)
                file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
                with os.fdopen(file, 'rb') as source:
                    before = os.fstat(source.fileno())
                    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                            or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                            or before.st_size != item['byteSize']):
                        raise ValueError('qualification export custody or size refused')
                    body = source.read(4194305)
                    after = os.fstat(source.fileno())
                path = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
                if (len(body) != item['byteSize'] or hashlib.sha256(body).hexdigest() != item['sha256']
                        or any(getattr(before, field) != getattr(after, field)
                            or getattr(before, field) != getattr(path, field) for field in fields)):
                    raise ValueError('qualification export differs from observed original')
                exported.append({**item, 'body': base64.b64encode(body).decode()})
            path = os.stat(selected['directory'], follow_symlinks=False)
            if (root.st_dev, root.st_ino) != (path.st_dev, path.st_ino):
                raise ValueError('qualification export directory changed')
            body = json.dumps({'files': exported})
            if len(body.encode()) > 12582912:
                raise ValueError('qualification export transport exceeds bound')
            print(body)
        finally:
            os.close(descriptor)
    """, {"directory": guest_directory, "rootIdentity": inventory["rootIdentity"], "files": files}, timeout=60)
    if len(encoded.encode()) > 12 * 1024 * 1024:
        raise ValueError("qualification export transport exceeds bound")
    result = json.loads(encoded)
    if set(result) != {"files"} or not isinstance(result["files"], list) or len(result["files"]) != len(files):
        raise ValueError("qualification exported batch shape differs")
    retained = []
    size = 0
    for expected, actual in zip(files, result["files"]):
        if (set(actual) != {"name", "sha256", "byteSize", "body"}
                or {key: actual[key] for key in expected} != expected):
            raise ValueError("qualification export selection differs")
        body = base64.b64decode(actual["body"], validate=True)
        size += len(body)
        if (len(body) != expected["byteSize"] or hashlib.sha256(body).hexdigest() != expected["sha256"]
                or size > 8 * 1024 * 1024):
            raise ValueError("qualification exported bytes differ")
        retained.append((expected, body))
    return retained


def retain_direct_qualification_files(worker, python, guest_directory, run_id, retention_label=None, *,
                                      host_directory=None):
    """Retain every observation in bounded batches without claiming completion."""
    root = qualification_retention_directory(run_id, retention_label)
    if host_directory is None:
        root.mkdir(mode=0o700, parents=True, exist_ok=False)
    elif Path(host_directory) != root:
        raise ValueError("qualification host directory differs from its exact original")
    custody = root.lstat()
    if (not stat.S_ISDIR(custody.st_mode) or custody.st_uid != os.geteuid()
            or stat.S_IMODE(custody.st_mode) != 0o700):
        raise ValueError("qualification host directory custody refused")
    inventory, inventory_body = qualification_guest_inventory(worker, python, guest_directory, run_id)
    manifest_item = next((item for item in inventory["files"] if item["name"] == "file-manifest.json"), None)
    manifest_body = None
    selected = [item for item in inventory["files"] if item["name"] != "file-manifest.json"]
    if manifest_item is not None:
        manifest_body = qualification_read_batch(worker, python, guest_directory, inventory, [manifest_item])[0][1]
        manifest = json.loads(manifest_body)
        if (not isinstance(manifest, dict) or set(manifest) != {"version", "runId", "files"}
                or manifest["version"] != 1 or manifest["runId"] != run_id
                or not isinstance(manifest["files"], list) or len(manifest["files"]) != len(selected)):
            raise ValueError("driver committed manifest differs from its original")
        committed = {}
        for item in manifest["files"]:
            if (not isinstance(item, dict) or set(item) != {"name", "sha256"}
                    or not isinstance(item["name"], str) or item["name"] in committed
                    or not isinstance(item["sha256"], str)):
                raise ValueError("driver manifest contains an invalid file original")
            committed[item["name"]] = item["sha256"]
        if committed != {item["name"]: item["sha256"] for item in selected}:
            raise ValueError("driver committed files differ from the complete observed inventory")
    descriptor = os.open(root / "observed-file-inventory.json",
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(inventory_body)
        output.flush()
        os.fsync(output.fileno())

    retained = []
    for batch in qualification_file_batches(selected):
        for item, body in qualification_read_batch(worker, python, guest_directory, inventory, batch):
            descriptor = os.open(root / item["name"], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "wb") as output:
                output.write(body)
                output.flush()
                os.fsync(output.fileno())
            retained.append(item)
    final_inventory, _ = qualification_guest_inventory(worker, python, guest_directory, run_id)
    if final_inventory != inventory:
        raise ValueError("qualification observed inventory changed during export")
    for name, body in (("file-manifest.json", manifest_body),):
        if body is None:
            continue
        descriptor = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            output.write(body)
            output.flush()
            os.fsync(output.fileno())
    return {"directory": str(root), "driverManifestPresent": manifest_item is not None,
        "manifestSha256": hashlib.sha256(manifest_body).hexdigest() if manifest_item else None,
        "observedInventorySha256": hashlib.sha256(inventory_body).hexdigest(), "files": retained}


def retain_direct_qualification_output(worker, python, guest_directory, host_directory, receipt, *,
                                       operator_root="/var/lib/hybrid-worker/operator", retention_label=None):
    """Retain only this invocation's bounded output without printing child errors.

    Each file has its own explicit outcome: a failed or oversized stderr copy
    cannot erase retained stdout or turn an unsuccessful invocation into success.
    """
    if (operator_root != "/var/lib/hybrid-worker/operator" and re.fullmatch(
            r"/var/lib/hybrid-worker/external-oci/[0-9a-f]{32}/operator", operator_root) is None):
        raise ValueError("qualification output operator directory differs")
    qualification_retention_directory(receipt["runId"], retention_label)
    expected_directory = operator_root + "/prequalification-" + receipt["runId"]
    if retention_label is not None:
        expected_directory += "-" + retention_label
    if guest_directory != receipt["guestDirectory"] or guest_directory != expected_directory:
        raise ValueError("qualification output directory differs from the current invocation")
    destination = Path(host_directory)
    custody = destination.lstat()
    if (not stat.S_ISDIR(custody.st_mode) or custody.st_uid != os.geteuid()
            or custody.st_mode & 0o077):
        raise ValueError("qualification output destination custody refused")

    observations = []
    for name, digest_field in (("stdout.log", "stdoutSha256"), ("stderr.log", "stderrSha256")):
        record = {"name": name, "state": "refused_or_unknown"}
        try:
            encoded = direct_guest_python(worker, python, """
                import base64, hashlib, os, stat
                from pathlib import Path

                root = Path(selected['root'])
                custody = root.lstat()
                if not stat.S_ISDIR(custody.st_mode) or custody.st_uid != os.geteuid() \\
                        or custody.st_mode & 0o077:
                    raise ValueError('invocation output directory custody refused')
                descriptor = os.open(root / selected['name'],
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(descriptor, 'rb') as source:
                    before = os.fstat(source.fileno())
                    if not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() \\
                            or before.st_mode & 0o077 or before.st_nlink != 1 \\
                            or before.st_size > 65536:
                        raise ValueError('invocation output custody or bound refused')
                    body = source.read(65537)
                    after = os.fstat(source.fileno())
                if len(body) != before.st_size or any(
                        getattr(before, field) != getattr(after, field)
                        for field in ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')):
                    raise ValueError('invocation output changed during retention')
                print(json.dumps({'body': base64.b64encode(body).decode(),
                    'sha256': hashlib.sha256(body).hexdigest(), 'byteSize': len(body)}))
            """, {"root": guest_directory, "name": name}, timeout=60)
            if len(encoded) > 90000:
                raise ValueError("qualification output transport exceeds bound")
            captured = json.loads(encoded)
            if set(captured) != {"body", "sha256", "byteSize"}:
                raise ValueError("qualification output transport differs")
            body = base64.b64decode(captured["body"], validate=True)
            digest = hashlib.sha256(body).hexdigest()
            if (len(body) > 65536 or type(captured["byteSize"]) is not int
                    or captured["byteSize"] != len(body) or captured["sha256"] != digest
                    or receipt[digest_field] != digest):
                raise ValueError("qualification output differs from the current invocation")

            descriptor = os.open(destination / name,
                                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "wb") as output:
                output.write(body)
                output.flush()
                os.fsync(output.fileno())
            record = {"name": name, "state": "retained", "byteSize": len(body), "sha256": digest}
        except Exception:
            # Transfer and custody failures stay value-free. The caller still
            # raises its original invocation failure after this record is saved.
            pass
        observations.append(record)
    return {"maximumFileBytes": 65536, "files": observations}


def observe_direct_prequalification_phase(worker, tools, origin, control_key_file,
                                         identity_file, run_id, phase, label,
                                         wait_seconds=0):
    """Inspect or requeue the exact original into a new evidence directory.

    The source-built driver authenticates every selected control and retains its
    request/reply commitments. Requeue selects only positively closed unverified
    immutable sources; it does not repeat Create, Close or provider mutation.
    Earlier evidence remains in its original directory.
    """
    if phase not in {"status", "requeue"} or not re.fullmatch(r"[0-9a-f]{64}", run_id):
        raise ValueError("qualification recovery requires its exact retained original")
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", label):
        raise ValueError("qualification recovery evidence label is invalid")
    if type(wait_seconds) is not int or not 0 <= wait_seconds <= 3600:
        raise ValueError("qualification recovery wait exceeds the driver bound")
    root = "/var/lib/hybrid-worker/operator/prequalification-" + run_id + "-" + label
    arguments = [tools["node"], tools["qualificationDriver"], "--origin", origin,
        "--control-key-file", control_key_file, "--identity-file", identity_file,
        "--output-dir", root + "/evidence", "--run-id", run_id,
        "--phase", phase, "--wait-seconds", str(wait_seconds)]
    receipt = json.loads(direct_guest_python(worker, tools["python"], """
        import hashlib, os, subprocess, time
        from pathlib import Path

        def bounded_output_sha256(path):
            with path.open('rb') as source:
                body = source.read(65537)
            return hashlib.sha256(body).hexdigest() if len(body) <= 65536 else None

        root = Path(selected['root'])
        root.mkdir(mode=0o700, exist_ok=False)
        environment = dict(os.environ)
        environment['NODE_EXTRA_CA_CERTS'] = '/etc/ssl/certs/ca-certificates.crt'
        os.umask(0o077)
        started = time.time_ns()
        with (root / 'stdout.log').open('xb') as stdout, (root / 'stderr.log').open('xb') as stderr:
            try:
                result = subprocess.run(selected['arguments'], env=environment,
                    stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                    check=False, timeout=selected['waitSeconds'] + 300)
                exit_code, timed_out = result.returncode, False
            except subprocess.TimeoutExpired:
                exit_code, timed_out = None, True
        print(json.dumps({'version': 1, 'runId': selected['runId'], 'phase': selected['phase'],
            'exitCode': exit_code, 'timedOut': timed_out, 'guestDirectory': str(root),
            'startedUnixNs': str(started), 'finishedUnixNs': str(time.time_ns()),
            'driverSha256': hashlib.sha256(Path(selected['driver']).read_bytes()).hexdigest(),
            'stdoutSha256': bounded_output_sha256(root / 'stdout.log'),
            'stderrSha256': bounded_output_sha256(root / 'stderr.log'),
            'scope': 'same retained qualification original; new invocation evidence; no fresh provider mutation'}))
    """, {"root": root, "arguments": arguments, "driver": tools["qualificationDriver"],
            "runId": run_id, "phase": phase, "waitSeconds": wait_seconds},
        timeout=wait_seconds + 360))
    if (receipt["runId"] != run_id or receipt["phase"] != phase or receipt["guestDirectory"] != root
            or (type(receipt["exitCode"]) is not int
                and not (receipt["timedOut"] is True and receipt["exitCode"] is None))):
        raise ValueError("qualification recovery process receipt differs")
    destination = retain_direct_qualification_process(receipt, label)
    invocation_output = retain_direct_qualification_output(
        worker, tools["python"], root, str(destination), receipt, retention_label=label)
    retain_direct_qualification_output_report(destination, invocation_output)
    retained = retain_direct_qualification_files(worker, tools["python"], root + "/evidence", run_id, label,
        host_directory=destination)
    report = {"version": 1, "process": receipt, "retained": retained,
              "invocationOutput": invocation_output}
    path = Path(retained["directory"]) / "fleet-invocation.json"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as output:
        json.dump(report, output, sort_keys=True, separators=(",", ":"))
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    if receipt["exitCode"] != 0:
        raise RuntimeError("qualification recovery invocation failed; exact original evidence retained")
    statuses = []
    for item in retained["files"]:
        if not item["name"].endswith("-status-capture.json"):
            continue
        captured = _closed_review_json((Path(retained["directory"]) / item["name"]).read_bytes())
        result = captured["result"]
        if (result["original"]["runId"] != run_id
                or result["inspectionOnly"] is not False):
            raise ValueError("recovery inspection does not describe this installed original source")
        statuses.append({"replySha256": item["sha256"], "objects": result["objects"]})
    if not statuses:
        raise ValueError("authenticated original status was not retained by the recovery driver")
    report["authenticatedStatuses"] = statuses
    return report


def observe_direct_qualification_worker_log(worker, python, process, operator_root,
                                             before=None, offset=None, length=None, end=None):
    """Read only the exact current runner's private log, or retain fixed unknown."""
    if process is None:
        return {"state": "unknown", "category": "worker_owner_not_selected"}
    root = operator_root.removesuffix("/operator")
    try:
        owner = {name: process[name] for name in
                 ("pid", "ownerUid", "startTicks", "logFile", "configurationSha256")}
        path = Path(owner["logFile"])
        if (path.parent != Path(root) or re.fullmatch(r"[a-z][a-z0-9-]{0,63}\.log", path.name) is None
                or type(owner["pid"]) is not int or owner["pid"] < 1
                or type(owner["ownerUid"]) is not int or owner["ownerUid"] < 0
                or not re.fullmatch(r"[0-9]{1,20}", owner["startTicks"])
                or not re.fullmatch(r"[0-9a-f]{64}", owner["configurationSha256"])):
            return {"state": "unknown", "category": "worker_owner_shape_refused"}
        return json.loads(direct_guest_python(worker, python, """
            import base64, hashlib, json, os, stat, time
            from pathlib import Path

            def observe():
                owner = selected['owner']
                proc = Path('/proc') / str(owner['pid'])
                try:
                    fields = (proc / 'stat').read_text().rpartition(') ')[2].split()
                    if (proc.stat().st_uid != owner['ownerUid'] or fields[0] == 'Z'
                            or fields[19] != owner['startTicks']):
                        return {'state': 'unknown', 'category': 'worker_lifetime_changed'}
                except FileNotFoundError:
                    return {'state': 'unknown', 'category': 'worker_lifetime_missing'}
                root = Path(selected['root'])
                if root.resolve() != root:
                    return {'state': 'unknown', 'category': 'worker_root_refused'}
                directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    metadata = os.fstat(directory)
                    if metadata.st_uid != owner['ownerUid'] or stat.S_IMODE(metadata.st_mode) != 0o700:
                        return {'state': 'unknown', 'category': 'worker_root_refused'}
                    descriptor = os.open(selected['name'], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                         dir_fd=directory)
                    with os.fdopen(descriptor, 'rb') as source:
                        metadata = os.fstat(source.fileno())
                        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != owner['ownerUid']
                                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_nlink != 1):
                            return {'state': 'unknown', 'category': 'worker_log_custody_refused'}
                        before = selected['before']
                        position = {'device': str(metadata.st_dev), 'inode': str(metadata.st_ino),
                                    'byteSize': metadata.st_size, 'observedUnixNs': str(time.time_ns()),
                                    'observedMonotonicNs': str(time.monotonic_ns()),
                                    'bootId': Path('/proc/sys/kernel/random/boot_id').read_text().strip()}
                        if before is not None and (position['device'] != before['device']
                                or position['inode'] != before['inode'] or position['bootId'] != before['bootId']
                                or metadata.st_size < before['byteSize']):
                            return {'state': 'unknown', 'category': 'worker_log_identity_changed'}
                        result = {'state': 'observed', 'position': position}
                        if selected['length'] is not None:
                            offset, length, end = selected['offset'], selected['length'], selected['end']
                            if (type(offset) is not int or type(length) is not int or type(end) is not int
                                    or before is None or offset < before['byteSize']
                                    or not 0 < length <= 1024 * 1024 or offset + length > end
                                    or end > metadata.st_size or end - before['byteSize'] > 16 * 1024 * 1024):
                                return {'state': 'unknown', 'category': 'worker_log_bound_refused'}
                            source.seek(offset)
                            body = source.read(length)
                            if len(body) != length:
                                return {'state': 'unknown', 'category': 'worker_log_prefix_changed'}
                            after = os.fstat(source.fileno())
                            if (after.st_nlink != 1 or after.st_uid != owner['ownerUid']
                                    or stat.S_IMODE(after.st_mode) != 0o600 or after.st_size < end):
                                return {'state': 'unknown', 'category': 'worker_log_custody_refused'}
                            result.update(body=base64.b64encode(body).decode(),
                                          sha256=hashlib.sha256(body).hexdigest())
                        # An append-only prefix is captured; later bytes remain outside it.
                        fields = (proc / 'stat').read_text().rpartition(') ')[2].split()
                        if (fields[0] == 'Z' or fields[19] != owner['startTicks']
                                or proc.stat().st_uid != owner['ownerUid']):
                            return {'state': 'unknown', 'category': 'worker_lifetime_changed'}
                        return result
                finally:
                    os.close(directory)

            try:
                result = observe()
            except (OSError, ValueError, IndexError):
                result = {'state': 'unknown', 'category': 'worker_log_observation_unavailable'}
            print(json.dumps(result))
        """, {"owner": owner, "root": root, "name": path.name, "before": before,
              "offset": offset, "length": length, "end": end}, timeout=30))
    except Exception:
        # Transport/observation errors must not replace the original child outcome.
        return {"state": "unknown", "category": "worker_log_observation_unavailable"}


def retain_direct_qualification_worker_log(worker, python, process, operator_root,
                                           before, destination, run_id):
    """Retain one bounded private interval before propagating the original failure."""
    summary = {"version": 1, "runId": run_id, "state": "unknown", "before": before,
               "after": None, "capturedBytes": 0, "sha256": None,
               "owner": None if before.get("state") != "observed" else {name: process.get(name) for name in
                   ("pid", "ownerUid", "startTicks", "logFile", "configurationSha256")},
               "scope": "selected Worker log prefix only; missing/later events and source joins remain unknown"}
    if before.get("state") != "observed":
        summary["category"] = before.get("category", "worker_log_observation_unavailable")
    else:
        after = observe_direct_qualification_worker_log(worker, python, process, operator_root,
                                                       before=before["position"])
        summary["after"] = after
        if after.get("state") != "observed":
            summary["category"] = after.get("category", "worker_log_observation_unavailable")
        else:
            start, end = before["position"]["byteSize"], after["position"]["byteSize"]
            if end - start > 16 * 1024 * 1024:
                summary["category"] = "worker_log_bound_refused"
            else:
                digest = hashlib.sha256()
                try:
                    descriptor = os.open(Path(destination) / "worker-runtime.log",
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    with os.fdopen(descriptor, "wb") as output:
                        offset = start
                        while offset < end:
                            length = min(1024 * 1024, end - offset)
                            chunk = observe_direct_qualification_worker_log(worker, python, process,
                                operator_root, before=before["position"], offset=offset, length=length, end=end)
                            if chunk.get("state") != "observed":
                                raise ValueError("selected private log interval unavailable")
                            body = base64.b64decode(chunk["body"], validate=True)
                            if len(body) != length or hashlib.sha256(body).hexdigest() != chunk["sha256"]:
                                raise ValueError("selected private log transport differs")
                            output.write(body)
                            digest.update(body)
                            summary["capturedBytes"] += len(body)
                            offset += length
                        output.flush()
                        os.fsync(output.fileno())
                    summary.update(state="retained", category="worker_log_interval_retained",
                                   sha256=digest.hexdigest(), file="worker-runtime.log")
                except Exception:
                    summary.update(category="worker_log_retention_unavailable",
                                   sha256=digest.hexdigest())
    descriptor = os.open(Path(destination) / "worker-runtime-observation.json",
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as output:
        json.dump(summary, output, sort_keys=True, separators=(",", ":"))
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    return summary


def run_direct_prequalification(worker, python, node, driver_file, origin,
                                control_key_file, identity_file, selector,
                                bulk_originals, metadata_originals, wait_seconds=600, *,
                                operator_root="/var/lib/hybrid-worker/operator", worker_process=None,
                                mixed_admission=None, maximum_parallel_objects=3):
    """Dispatch one fresh protected run and preserve terminal or incomplete facts."""
    counts = direct_qualification_original_counts(maximum_parallel_objects)
    if len(bulk_originals) != counts["bulk"] or len(metadata_originals) != counts["metadata"]:
        raise ValueError("prequalification originals do not fill the installed object pool")
    if type(wait_seconds) is not int or not 1 <= wait_seconds <= 3600:
        raise ValueError("qualification wait exceeds the existing driver's bound")
    originals = [*bulk_originals, *metadata_originals]
    if any(not isinstance(item["file"], str) or not item["file"].startswith("/")
           for item in originals):
        raise ValueError("qualification sources require explicit Worker file paths")
    if mixed_admission is None or set(mixed_admission) != {"s3", "tools", "identity"}:
        raise ValueError("prequalification requires an explicitly owned mixed admission caller")
    if operator_root != "/var/lib/hybrid-worker/operator":
        raise ValueError("paired qualification mixed admission is not yet wired")
    run_id = os.urandom(32).hex()
    if operator_root != "/var/lib/hybrid-worker/operator" and re.fullmatch(
            r"/var/lib/hybrid-worker/external-oci/[0-9a-f]{32}/operator", operator_root) is None:
        raise ValueError("External qualification custody root differs")
    root = operator_root + "/prequalification-" + run_id
    manifest = {"provider": {"kind": "external", "selector": selector},
                "objects": [{"file": item["file"], "metadata": item["metadata"]}
                            for item in originals]}
    encoded = base64.b64encode(json.dumps(manifest, separators=(",", ":")).encode()).decode()
    arguments = [node, driver_file, "--origin", origin, "--control-key-file", control_key_file,
                 "--identity-file", identity_file, "--manifest-file", root + "/manifest.json",
                 "--output-dir", root + "/evidence", "--run-id", run_id,
                 "--wait-seconds", str(wait_seconds)]
    worker_log_before = observe_direct_qualification_worker_log(
        worker, python, worker_process, operator_root)
    arguments += ["--mixed-admission-file", root + "/mixed-admission-release.json"]
    receipt = run_mixed_prequalification(worker, mixed_admission["s3"], mixed_admission["tools"],
        root, run_id, arguments, encoded, originals, mixed_admission["identity"], worker_process,
        wait_seconds, held_bulk=counts["heldBulk"])
    if receipt["runId"] != run_id or (
        type(receipt["exitCode"]) is not int
        and not (receipt["exitCode"] is None and (receipt["timedOut"] is True or receipt.get("childReaped") is False))
    ):
        raise ValueError("qualification process receipt differs from its original")
    if receipt["guestDirectory"] != root:
        raise ValueError("qualification process output directory differs")
    destination = retain_direct_qualification_process(receipt)
    invocation_output = retain_direct_qualification_output(
        worker, python, root, str(destination), receipt, operator_root=operator_root)
    retain_direct_qualification_output_report(destination, invocation_output)
    worker_log = None
    if receipt["exitCode"] != 0 or receipt.get("ownerFailure") is not None:
        try:
            worker_log = retain_direct_qualification_worker_log(worker, python, worker_process,
                operator_root, worker_log_before, destination, run_id)
        except Exception:
            worker_log = {"state": "unknown", "category": "worker_log_retention_unavailable"}
    retained = retain_direct_qualification_files(worker, python, root + "/evidence", run_id,
        host_directory=destination)
    result = {"process": receipt, "retained": retained, "sourceOriginals": originals,
              "invocationOutput": invocation_output, "workerLogObservation": worker_log}
    descriptor = os.open(Path(retained["directory"]) / "fleet-invocation.json",
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as output:
        json.dump(result, output, sort_keys=True, separators=(",", ":"))
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    if receipt["exitCode"] != 0 or receipt.get("ownerFailure") is not None:
        raise RuntimeError("actual protected prequalification failed; originals and evidence retained")
    return result
