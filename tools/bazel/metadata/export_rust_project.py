"""Exports a rust-analyzer `rust-project.json` from Bazel aspect build events.

Consumes `*.rust_analyzer_crate_spec.json` files produced by
`@rules_rust//rust:defs.bzl%rust_analyzer_aspect`, resolves Bazel path
placeholders against the real checkout and output base, hydrates AOS-emitted
`rustc_env_files` / `OUT_DIR` / build-script cfg flags, consolidates duplicate
crate IDs (e.g. library + unit-test targets sharing a root module), and emits a
deterministic `rust-project.json` referencing the AOS `rust-src` sysroot.
"""

import argparse
import json
from pathlib import Path
from urllib.parse import unquote, urlparse


WORKSPACE_TEMPLATE = "__WORKSPACE__/"
EXEC_ROOT_TEMPLATE = "__EXEC_ROOT__/"
OUTPUT_BASE_TEMPLATE = "__OUTPUT_BASE__/"


def collect_spec_paths(events: list[dict]) -> list[Path]:
    """Extracts completed `*.rust_analyzer_crate_spec.json` paths from BEP events."""
    named_sets: dict[str, dict] = {}
    roots: list[str] = []
    local_exec_root: str | None = None
    for event in events:
        workspace_info = event.get("workspaceInfo")
        if isinstance(workspace_info, dict) and workspace_info.get("localExecRoot"):
            local_exec_root = workspace_info["localExecRoot"]
        event_id = event.get("id", {})
        if "namedSet" in event_id:
            named_sets[event_id["namedSet"]["id"]] = event["namedSetOfFiles"]
        if "targetCompleted" in event_id:
            completed = event.get("completed", {})
            if not completed.get("success"):
                raise ValueError("cannot export rust-project.json from an unsuccessful Bazel build")
            for group in completed.get("outputGroup", []):
                if group.get("name") == "rust_analyzer_crate_spec":
                    roots.extend(item["id"] for item in group.get("fileSets", []))

    visited: set[str] = set()
    specs: set[Path] = set()
    while roots:
        identifier = roots.pop()
        if identifier in visited:
            continue
        visited.add(identifier)
        files = named_sets.get(identifier, {})
        roots.extend(item["id"] for item in files.get("fileSets", []))
        for item in files.get("files", []):
            if item.get("name", "").endswith(".rust_analyzer_crate_spec.json"):
                uri = urlparse(item.get("uri", ""))
                if uri.scheme == "file" and not uri.netloc:
                    specs.add(Path(unquote(uri.path)))
                elif uri.scheme == "bytestream" and local_exec_root:
                    parts = list(item.get("pathPrefix", [])) + [item["name"]]
                    if any(
                        not p or p.startswith("/") or "\\" in p or ".." in p.split("/")
                        for p in parts
                    ):
                        raise ValueError(f"invalid remote output path in BEP: {parts!r}")
                    candidate = Path(local_exec_root).joinpath(*parts)
                    if not candidate.is_file():
                        raise ValueError(f"remote-cached spec not materialized locally: {candidate}")
                    specs.add(candidate)
                else:
                    raise ValueError(f"rust-project export requires a local output URI: {item['uri']!r}")
    return sorted(specs)


def expand_placeholder(value: str, workspace: Path, execroot: Path, output_base: Path) -> str:
    """Replaces rules_rust path placeholders with concrete filesystem paths."""
    if value.startswith(WORKSPACE_TEMPLATE):
        return str(workspace / value[len(WORKSPACE_TEMPLATE):])
    if value.startswith(EXEC_ROOT_TEMPLATE):
        return str(execroot / value[len(EXEC_ROOT_TEMPLATE):])
    if value.startswith(OUTPUT_BASE_TEMPLATE):
        return str(output_base / value[len(OUTPUT_BASE_TEMPLATE):])
    return value


def _load_env_file(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path.is_file():
        return env
    for raw_line in path.read_text().splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key:
            env[key] = value
    return env


def _load_build_script_cfgs(path: Path) -> list[str]:
    cfgs: list[str] = []
    if not path.is_file():
        return cfgs
    lines = [line.strip() for line in path.read_text().splitlines() if line.strip()]
    index = 0
    while index < len(lines):
        token = lines[index]
        if token == "--cfg" and index + 1 < len(lines):
            cfgs.append(lines[index + 1])
            index += 2
            continue
        if token.startswith("--cfg="):
            cfgs.append(token[len("--cfg="):])
        index += 1
    return cfgs


def _normalize_crate_spec(
    raw: dict,
    workspace: Path,
    execroot: Path,
    output_base: Path,
) -> dict:
    """Expands placeholders and hydrates env files / build-script cfgs for one spec."""
    root_module = expand_placeholder(raw["root_module"], workspace, execroot, output_base)
    include_dirs = [
        expand_placeholder(d, workspace, execroot, output_base)
        for d in raw.get("source", {}).get("include_dirs", [])
    ]
    exclude_dirs = [
        expand_placeholder(d, workspace, execroot, output_base)
        for d in raw.get("source", {}).get("exclude_dirs", [])
    ]

    env = {
        k: expand_placeholder(v, workspace, execroot, output_base)
        for k, v in raw.get("env", {}).items()
    }
    for env_file_raw in raw.get("aos_rustc_env_files", []):
        env_file = Path(expand_placeholder(env_file_raw, workspace, execroot, output_base))
        for key, value in _load_env_file(env_file).items():
            env.setdefault(key, value)

    cfgs = list(raw.get("cfg", []))
    if raw.get("aos_out_dir"):
        out_dir = expand_placeholder(raw["aos_out_dir"], workspace, execroot, output_base)
        env.setdefault("OUT_DIR", out_dir)
        if out_dir not in include_dirs:
            include_dirs.append(out_dir)
    if raw.get("aos_build_script_flags"):
        flags_file = Path(
            expand_placeholder(raw["aos_build_script_flags"], workspace, execroot, output_base)
        )
        cfgs.extend(_load_build_script_cfgs(flags_file))

    build_info = raw.get("build")
    if build_info:
        build_info = {
            "label": build_info["label"],
            "build_file": expand_placeholder(
                build_info["build_file"], workspace, execroot, output_base
            ),
            "target_kind": "test" if raw.get("is_test") else (
                "bin" if raw.get("crate_type") == "bin" else "lib"
            ),
        }

    proc_macro_dylib = raw.get("proc_macro_dylib_path")
    if proc_macro_dylib:
        proc_macro_dylib = expand_placeholder(
            proc_macro_dylib, workspace, execroot, output_base
        )

    return {
        "crate_id": raw["crate_id"],
        "display_name": raw["display_name"],
        "root_module": root_module,
        "edition": raw["edition"],
        "deps": list(raw.get("deps", [])),
        "aliases": dict(raw.get("aliases", {})),
        "cfg": list(dict.fromkeys(cfgs)),
        "env": env,
        "is_workspace_member": bool(raw.get("is_workspace_member", False)),
        "is_proc_macro": raw.get("crate_type") == "proc-macro",
        "is_test": bool(raw.get("is_test", False)),
        "proc_macro_dylib_path": proc_macro_dylib,
        "target": expand_placeholder(raw["target"], workspace, execroot, output_base)
        if raw.get("target")
        else None,
        "source": {
            "include_dirs": list(dict.fromkeys(include_dirs)),
            "exclude_dirs": list(dict.fromkeys(exclude_dirs)),
        },
        "build": build_info,
    }


def _merge_crate_entry(entry: dict, normalized: dict) -> None:
    """Merges a duplicate crate_id spec (e.g. unit-test target) into an existing entry."""
    for dep in normalized["deps"]:
        if dep not in entry["deps"]:
            entry["deps"].append(dep)
    entry["aliases"].update(normalized["aliases"])
    for cfg in normalized["cfg"]:
        if cfg not in entry["cfg"]:
            entry["cfg"].append(cfg)
    for key, value in normalized["env"].items():
        entry["env"].setdefault(key, value)
    for directory in normalized["source"]["include_dirs"]:
        if directory not in entry["source"]["include_dirs"]:
            entry["source"]["include_dirs"].append(directory)
    for directory in normalized["source"]["exclude_dirs"]:
        if directory not in entry["source"]["exclude_dirs"]:
            entry["source"]["exclude_dirs"].append(directory)
    if normalized["proc_macro_dylib_path"] and not entry["proc_macro_dylib_path"]:
        entry["proc_macro_dylib_path"] = normalized["proc_macro_dylib_path"]
    if normalized["build"] and (entry["build"] is None or normalized["is_test"]):
        entry["build"] = normalized["build"]


def _finalize_crates(consolidated: dict[str, dict]) -> list[dict]:
    """Resolves crate_id dependencies into sorted rust-project.json crate indices."""
    ordered_ids = sorted(consolidated.keys())
    id_to_index = {crate_id: idx for idx, crate_id in enumerate(ordered_ids)}

    crates: list[dict] = []
    for crate_id in ordered_ids:
        entry = consolidated[crate_id]
        deps_list = []
        seen_dep_names: set[tuple[int, str]] = set()
        for dep_id in entry["deps"]:
            if dep_id not in id_to_index:
                continue
            dep_idx = id_to_index[dep_id]
            dep_name = entry["aliases"].get(dep_id) or consolidated[dep_id]["display_name"]
            pair = (dep_idx, dep_name)
            if pair in seen_dep_names:
                continue
            seen_dep_names.add(pair)
            deps_list.append({"crate": dep_idx, "name": dep_name})

        crate_obj: dict = {
            "display_name": entry["display_name"],
            "root_module": entry["root_module"],
            "edition": entry["edition"],
            "deps": deps_list,
            "cfg": entry["cfg"],
            "env": entry["env"],
            "is_workspace_member": entry["is_workspace_member"],
            "is_proc_macro": entry["is_proc_macro"],
        }
        if entry["proc_macro_dylib_path"]:
            crate_obj["proc_macro_dylib_path"] = entry["proc_macro_dylib_path"]
        if entry["target"]:
            crate_obj["target"] = entry["target"]
        if entry["source"]["include_dirs"] or entry["source"]["exclude_dirs"]:
            crate_obj["source"] = entry["source"]
        if entry["build"]:
            crate_obj["build"] = entry["build"]
        crates.append(crate_obj)
    return crates


def build_rust_project(
    spec_paths: list[Path],
    workspace: Path,
    execroot: Path,
    output_base: Path,
    sysroot: Path,
) -> dict:
    """Consolidates crate specs into a complete `rust-project.json` dictionary."""
    workspace = workspace.resolve()
    execroot = execroot.resolve()
    output_base = output_base.resolve()
    sysroot = sysroot.resolve()

    consolidated: dict[str, dict] = {}
    for spec_path in spec_paths:
        raw = json.loads(spec_path.read_text())
        normalized = _normalize_crate_spec(raw, workspace, execroot, output_base)
        crate_id = normalized["crate_id"]
        entry = consolidated.get(crate_id)
        if entry is None:
            consolidated[crate_id] = normalized
        else:
            _merge_crate_entry(entry, normalized)

    sysroot_src = sysroot / "developer/rust-src/library"
    return {
        "sysroot": str(sysroot),
        "sysroot_src": str(sysroot_src),
        "crates": _finalize_crates(consolidated),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True, type=Path)
    parser.add_argument("--workspace", required=True, type=Path)
    parser.add_argument("--execroot", required=True, type=Path)
    parser.add_argument("--output-base", required=True, type=Path)
    parser.add_argument("--sysroot", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    options = parser.parse_args()

    events = [json.loads(line) for line in options.events.read_text().splitlines() if line]
    spec_paths = collect_spec_paths(events)
    if not spec_paths:
        raise SystemExit("no rust_analyzer_crate_spec files found in build events")

    project = build_rust_project(
        spec_paths=spec_paths,
        workspace=options.workspace,
        execroot=options.execroot,
        output_base=options.output_base,
        sysroot=options.sysroot,
    )
    options.output.parent.mkdir(parents=True, exist_ok=True)
    options.output.write_text(json.dumps(project, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
