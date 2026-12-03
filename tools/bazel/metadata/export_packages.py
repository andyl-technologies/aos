"""Exports only completed Bazel package manifests and their declared artifacts.

Build-event file URIs locate current outputs without assuming a configuration
directory or searching bazel-bin. Installation paths are checked again here at
the Nix trust boundary, independently of Starlark analysis.
"""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
from urllib.parse import unquote, urlparse


def relative_path(value):
    """Rejects absolute paths, traversal, ambiguous components, and backslashes."""
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError(f"invalid artifact path: {value!r}")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in value.split("/")):
        raise ValueError(f"invalid artifact path: {value!r}")
    return path


def resolve_output_path(item, local_exec_root):
    """Resolves a BEP file entry to its materialized local output path."""
    uri = urlparse(item.get("uri", ""))
    if uri.scheme == "file" and not uri.netloc:
        return Path(unquote(uri.path))
    if uri.scheme == "bytestream" and local_exec_root:
        prefix = [relative_path(part) for part in item.get("pathPrefix", [])]
        name = relative_path(item.get("name", ""))
        candidate = Path(local_exec_root).joinpath(*prefix, name)
        if not candidate.is_file():
            raise ValueError(f"remote-cached output is not materialized locally: {candidate}")
        return candidate
    raise ValueError("package export requires a local Bazel output URI")


def completed_manifests(events):
    """Finds manifests reachable from successful requested target output groups."""
    named_sets = {}
    roots = []
    local_exec_root = None
    for event in events:
        workspace_info = event.get("workspaceInfo")
        if isinstance(workspace_info, dict) and workspace_info.get("localExecRoot"):
            local_exec_root = workspace_info["localExecRoot"]
        if "namedSet" in event.get("id", {}):
            named_sets[event["id"]["namedSet"]["id"]] = event["namedSetOfFiles"]
        if "targetCompleted" in event.get("id", {}):
            completed = event.get("completed", {})
            if not completed.get("success"):
                raise ValueError("cannot export an unsuccessful Bazel target")
            for group in completed.get("outputGroup", []):
                if group["name"] in {"default", "aos_package"}:
                    roots.extend(item["id"] for item in group.get("fileSets", []))
    visited = set()
    manifests = set()
    while roots:
        identifier = roots.pop()
        if identifier in visited:
            continue
        visited.add(identifier)
        files = named_sets[identifier]
        roots.extend(item["id"] for item in files.get("fileSets", []))
        for item in files.get("files", []):
            if item.get("name", "").endswith(".aos-package.json"):
                manifests.add(resolve_output_path(item, local_exec_root))
    return sorted(manifests)


def export_manifest(manifest, output):
    """Validates and copies one package, recording digests of installed bytes."""
    metadata = json.loads(manifest.read_text())
    if metadata.get("schema_version") != 1:
        raise ValueError("unsupported package manifest version")
    for key in ["label", "name", "version", "license", "license_domain"]:
        if not isinstance(metadata.get(key), str) or not metadata[key]:
            raise ValueError(f"missing package metadata: {key}")
    identifier = hashlib.sha256(metadata["label"].encode()).hexdigest()
    package = output / identifier
    package.mkdir(parents=True)
    destinations = set()
    artifacts = []
    for entry in metadata["artifacts"]:
        destination = relative_path(entry["destination"])
        source_name = relative_path(entry["source"])
        if str(destination) in destinations:
            raise ValueError(f"duplicate package destination: {destination}")
        destinations.add(str(destination))
        mode = entry["mode"]
        if mode not in {"0644", "0755"}:
            raise ValueError(f"unsupported artifact mode: {mode}")
        source = manifest.parent / source_name
        if not source.is_file():
            raise ValueError(f"missing package artifact: {source}")
        target = package / "files" / destination
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(int(mode, 8))
        with target.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        artifacts.append({
            "destination": str(destination), "mode": mode,
            "sha256": digest,
        })
    metadata["artifacts"] = artifacts
    (package / "manifest.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
    return metadata["label"], identifier


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    options = parser.parse_args()
    events = [json.loads(line) for line in options.events.read_text().splitlines() if line]
    options.output.mkdir(parents=True, exist_ok=True)
    index = {}
    for manifest in completed_manifests(events):
        label, identifier = export_manifest(manifest, options.output)
        if label in index:
            raise ValueError(f"multiple configurations export the same package label: {label}")
        index[label] = identifier
    (options.output / "index.json").write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
