"""Checks exported toolchain interpreters, loaders, and compiler contracts.

The JSON input maps tier names to maps of tool names and output paths. Build
dependencies and strings in documentation are deliberately not executable
dependencies. Missing outputs or inspection failures never count as a pass.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess

import toolchain_boundaries_probes as _probes
from toolchain_boundaries_probes import C_ONLY_TIERS
from toolchain_elf import inspect_elf


def inside(path, roots):
    """Resolves aliases before testing membership in a tier's output roots."""
    resolved = Path(path).resolve(strict=True)
    return any(resolved == root or root in resolved.parents for root in roots)


def inspect_path(path, root, roots, readelf=None, default_library_paths=()):
    """Checks executable aliases, loaders, and shebangs, excluding metadata."""
    executable_tree = path.relative_to(root).parts[0] in {
        "bin", "sbin", "lib", "libexec",
    }
    if path.is_symlink() and not path.exists() and executable_tree:
        return ["dangling executable or library alias"]

    executable_file = path.is_file() and os.access(path, os.X_OK)
    executable_alias = executable_file or (path.is_dir() and executable_tree)
    reasons = []
    if path.is_symlink() and executable_alias and not inside(path, roots):
        reasons.append("symlink leaves exported tier outputs")
    if not path.is_file() or not (executable_file or executable_tree):
        return reasons

    with path.open("rb") as source:
        prefix = source.read(4096)
    if prefix.startswith(b"\x7fELF"):
        if path.is_symlink() and not executable_alias and not inside(path, roots):
            reasons.append("ELF library symlink leaves exported tier outputs")
        if readelf is not None:
            reasons.extend(inspect_elf(path, roots, readelf, default_library_paths))
    if not executable_file or not prefix.startswith(b"#!"):
        return reasons

    words = prefix.splitlines()[0][2:].decode("utf-8").split()
    if not words or not Path(words[0]).is_absolute():
        reasons.append("missing or relative interpreter")
    elif not inside(words[0], roots):
        reasons.append(f"interpreter leaves exported tier: {words[0]}")
    elif Path(words[0]).resolve(strict=True).name == "env":
        reasons.append("env shebang defers interpreter selection to ambient PATH")
    return reasons


def inspect_drivers(packages, reject):
    """Asks every public compiler alias which assembler and linker it uses."""
    gcc = Path(packages["gcc"]) / "bin/gcc"
    drivers = {gcc}
    try:
        drivers.update(
            path for path in gcc.parent.iterdir()
            if re.search(r"(?:^|-)(?:gcc|g\+\+|cc|c\+\+)(?:-[0-9][0-9.]*)?$", path.name)
        )
    except OSError as error:
        reject(gcc.parent, f"cannot enumerate compiler drivers: {error}")

    # A modern-looking wrapper can still select a historical assembler via
    # GCC specs or -B. Ask the actual exported drivers with no ambient tools.
    for driver in sorted(drivers):
        for program in ("as", "ld"):
            expected = Path(packages["binutils"]) / "bin" / program
            try:
                result = subprocess.run(
                    [str(driver), f"-print-prog-name={program}"],
                    env={"PATH": "/nonexistent", "LC_ALL": "C"},
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=True,
                )
                selected = Path(result.stdout.strip())
                matches = (
                    selected.is_absolute()
                    and selected.resolve(strict=True) == expected.resolve(strict=True)
                )
                if not matches:
                    reject(driver, f"{program} selects {selected}; expected {expected}")
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                reject(driver, f"cannot establish {program} selection: {error}")


def inspect_recipe_shell(packages, directory, environment, emulator=None):
    """Runs a Make recipe without overriding its compiled shell selection."""
    return _probes.inspect_recipe_shell(
        packages, directory, environment, emulator, run=subprocess.run,
    )


def run_compiled_probe(
    compiler, source, directory, environment, roots, readelf,
    default_library_paths, dynamic,
):
    """Compiles, attributes, inspects, and runs one optimized probe."""
    return _probes.run_compiled_probe(
        compiler, source, directory, environment, roots, readelf,
        default_library_paths, dynamic, run=subprocess.run, is_inside=inside,
    )


def inspect_mtrace(executable, directory, environment):
    """Checks balanced allocations and a real leak through the installed script."""
    return _probes.inspect_mtrace(executable, directory, environment, run=subprocess.run)


def inspect_perl_config(executable, packages, roots, environment):
    """Checks retained compiler settings before using Perl's build interface."""
    return _probes.inspect_perl_config(
        executable, packages, roots, environment, run=subprocess.run, is_inside=inside,
    )


def inspect_perl_compiler(executable, directory, environment):
    """Checks Perl's installed build configuration and filesystem behavior."""
    return _probes.inspect_perl_compiler(executable, directory, environment, run=subprocess.run)


def inspect_runtime(
    name, packages, roots, syscall_source, readelf, cxx_source, reject,
    default_library_paths, emulator=None,
):
    """Checks recipe execution and the C/C++ header and library contracts."""
    return _probes.inspect_runtime(
        name, packages, roots, syscall_source, readelf, cxx_source, reject,
        default_library_paths, emulator, run=subprocess.run, is_inside=inside,
    )


def inspect_tier(name, packages, syscall_source=None, readelf=None, cxx_source=None, emulator=None):
    """Returns violations at the public export boundary of one tier."""
    violations = []

    def reject(path, reason):
        violations.append({"tier": name, "path": str(path), "reason": reason})

    roots = []
    for path in sorted(set(packages.values())):
        try:
            roots.append(Path(path).resolve(strict=True))
        except OSError as error:
            reject(path, f"unavailable output: {error}")

    default_library_paths = []
    if "glibc" in packages:
        default_library_paths.append(Path(packages["glibc"]) / "lib")

    # Do not follow directory symlinks recursively: GCC links a whole target
    # tree, which can contain cycles. Every exported root is scanned directly;
    # external executable directory aliases must still stay inside this tier.
    for root in roots:
        entries = os.walk(root, onerror=lambda error: reject(root, str(error)))
        for directory, directories, filenames in entries:
            for filename in directories + filenames:
                path = Path(directory) / filename
                try:
                    reasons = inspect_path(path, root, roots, readelf, default_library_paths)
                    for reason in reasons:
                        reject(path, reason)
                except (OSError, UnicodeError, RuntimeError, subprocess.SubprocessError) as error:
                    reject(path, f"cannot inspect executable dependency: {error}")

    if "gcc" not in packages or "binutils" not in packages:
        reject(name, "tier must declare gcc and binutils outputs")
        return violations

    inspect_drivers(packages, reject)
    inspect_runtime(
        name, packages, roots, syscall_source, readelf, cxx_source, reject,
        default_library_paths, emulator,
    )
    return violations


def main():
    """Writes a machine-readable report and fails on any violation."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--syscall-source", type=Path, required=True)
    parser.add_argument("--readelf", type=Path, required=True)
    parser.add_argument("--cxx-source", type=Path, required=True)
    parser.add_argument("--emulator", type=Path, help="declared QEMU executable for foreign processes")
    arguments = parser.parse_args()
    inventory = json.loads(arguments.inventory.read_text())
    if not inventory:
        parser.error("the tier inventory must not be empty")

    violations = []
    for name, packages in sorted(inventory.items()):
        violations.extend(inspect_tier(
            name, packages, arguments.syscall_source, arguments.readelf, arguments.cxx_source,
            arguments.emulator,
        ))
    report = {"schema_version": 1, "tiers": sorted(inventory), "violations": violations}
    if arguments.emulator is not None:
        report["emulator"] = str(arguments.emulator.resolve())
    arguments.report.write_text(json.dumps(report, indent=2) + "\n")
    for violation in violations:
        print(f"{violation['tier']}: {violation['path']}: {violation['reason']}")
    return bool(violations)


if __name__ == "__main__":
    raise SystemExit(main())
