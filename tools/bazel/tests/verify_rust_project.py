"""Verifies exported rust-project.json structure and workspace crate entries."""

import json
from pathlib import Path
import sys


EXPECTED_CRATES = ("aos_core", "aos_build_api", "aos_boot_identity")


def verify_rust_project(project_path: Path, workspace_path: Path) -> None:
    project = json.loads(project_path.read_text())
    ws = workspace_path.resolve()
    sysroot = Path(project["sysroot"])
    sysroot_src = Path(project["sysroot_src"])

    assert sysroot.is_dir(), f"missing sysroot: {sysroot}"
    assert sysroot_src.is_dir(), f"missing sysroot_src: {sysroot_src}"
    assert (sysroot_src / "core/src/lib.rs").is_file(), f"missing core lib.rs under {sysroot_src}"

    crates = project["crates"]
    by_name = {c["display_name"]: c for c in crates}
    for name in EXPECTED_CRATES:
        assert name in by_name, f"missing workspace crate {name} in rust-project.json"
        entry = by_name[name]
        assert entry["is_workspace_member"], f"expected {name} to be workspace member"
        assert Path(entry["root_module"]).is_file(), f"missing root_module for {name}: {entry['root_module']}"
        assert entry["root_module"].startswith(str(ws)), f"root_module not under workspace: {entry['root_module']}"

    assert by_name["aos_build_api"]["env"].get("OUT_DIR"), "expected build-script OUT_DIR on aos_build_api"
    assert any(
        c.get("is_proc_macro") and c.get("proc_macro_dylib_path") for c in crates
    ), "expected proc-macro crate with dylib path in rust-project.json"
    for crate in crates:
        for dep in crate["deps"]:
            assert 0 <= dep["crate"] < len(crates), f"out-of-range dep index in {crate['display_name']}: {dep}"


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        raise SystemExit("usage: verify_rust_project.py <rust-project.json> <workspace>")
    verify_rust_project(Path(args[0]), Path(args[1]))


if __name__ == "__main__":
    main()
