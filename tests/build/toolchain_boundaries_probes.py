"""Runtime contract probes for exported toolchain tiers.

Exercises Make recipe shell selection, Perl Config and ExtUtils::CBuilder
contracts, glibc mtrace, and compiled static/dynamic C and C++ probes inside
an isolated environment restricted to the tier's exported roots.
"""

import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile

from toolchain_elf import inspect_elf


C_ONLY_TIERS = {"bootstrap", "gcc3_4", "gcc3_4_cross", "gcc4_1"}


def _default_inside(path, roots):
    """Resolves aliases before testing membership in a tier's output roots."""
    resolved = Path(path).resolve(strict=True)
    return any(resolved == root or root in resolved.parents for root in roots)


def inspect_recipe_shell(packages, directory, environment, emulator=None, run=subprocess.run):
    """Runs a Make recipe without overriding its compiled shell selection."""
    makefile = Path(directory) / "Makefile"
    readlink = Path(packages["coreutils"]) / "bin/readlink"

    # The trailing builtin prevents the shell from replacing itself with readlink.
    # Check pwd inside the sandbox too: a host-side check misses bind-mount bugs.
    commands = ["pwd -P >/dev/null || exit 1"]
    if emulator is not None:
        # The kernel reports QEMU as the process executable. Bash initializes
        # BASH to the guest shell path; the clean probe environment supplies no
        # BASH value that could substitute an unrelated shell's identity.
        commands.append("printf '%s\\n' \"$$BASH\"")
    commands.append(f"{readlink} -f /proc/$$$$/exe")
    makefile.write_text("all:\n\t@" + "; ".join(commands) + "; :\n")
    result = run(
        [str(Path(packages["gnumake"]) / "bin/make"), "-f", str(makefile)],
        cwd=directory,
        env=environment,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )

    expected = (Path(packages["bash"]) / "bin/bash").resolve(strict=True)
    identities = result.stdout.splitlines()
    allowed_executables = {expected}
    if emulator is not None:
        if len(identities) != 2:
            return "Make recipe must report both its guest shell and process executable"
        guest = Path(identities.pop(0))
        if not guest.is_absolute() or guest.resolve(strict=True) != expected:
            return f"Make recipe selects guest shell {guest}; expected {expected}"
        allowed_executables.add(Path(emulator).resolve(strict=True))

    if len(identities) != 1:
        return "Make recipe must report exactly one process executable"
    selected = Path(identities[0])
    if not selected.is_absolute() or selected.resolve(strict=True) not in allowed_executables:
        allowed = " or ".join(str(path) for path in sorted(allowed_executables))
        return f"Make recipe selects {selected}; expected {allowed}"
    return None


def run_compiled_probe(
    compiler, source, directory, environment, roots, readelf,
    default_library_paths, dynamic, run=subprocess.run, is_inside=_default_inside,
):
    """Compiles, attributes, inspects, and runs one optimized probe."""
    mode = "dynamic" if dynamic else "static"
    executable = Path(directory) / f"program-{mode}"
    arguments = [str(compiler), "-O2", "-Wl,-t"]
    if not dynamic:
        arguments.append("-static")
    arguments.extend([str(Path(source).resolve()), "-o", str(executable)])

    # The floating-point printf regression requires the compiler's optimizer.
    result = run(
        arguments,
        cwd=directory,
        env=environment,
        check=True,
        capture_output=True,
        text=True,
        timeout=120,
    )
    trace = result.stdout + result.stderr
    selected_paths = {
        Path(match.rstrip(".,:;"))
        for match in re.findall(r"/nix/store/[^\s()]+", trace)
    }
    if not selected_paths:
        raise RuntimeError(f"{mode} linker trace contains no selected store inputs")
    for path in selected_paths:
        if not path.exists() or not is_inside(path, roots):
            raise RuntimeError(f"{mode} linker selected input outside exported tier: {path}")

    if dynamic:
        reasons = inspect_elf(executable, roots, readelf, default_library_paths)
        if reasons:
            raise RuntimeError(f"dynamic ELF contract failed: {'; '.join(reasons)}")

    run(
        [str(executable)],
        cwd=directory,
        env=environment,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )


def inspect_mtrace(executable, directory, environment, run=subprocess.run):
    """Checks balanced allocations and a real leak through the installed script."""
    trace = Path(directory) / "allocations.trace"
    cases = (
        ("+ 0x1234 0x10\n- 0x1234\n", 0, "No memory leaks."),
        ("+ 0x1234 0x10\n", 1, "Memory not freed:"),
    )
    for data, expected_status, expected_message in cases:
        trace.write_text(data)
        result = run(
            [str(executable), str(trace)],
            cwd=directory,
            env=environment,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != expected_status or expected_message not in result.stdout:
            return f"mtrace did not report {expected_message!r}: {result.stdout}{result.stderr}"
    return None


def inspect_perl_config(
    executable, packages, roots, environment, run=subprocess.run, is_inside=_default_inside,
):
    """Checks retained compiler settings before using Perl's build interface."""
    fields = ("cc", "ar", "nm", "ranlib", "ccflags", "cppflags", "ldflags", "lddlflags")
    result = run(
        [str(executable), "-MConfig", "-e",
         'print join("\\0", map { defined($Config{$_}) ? $Config{$_} : "" } @ARGV)',
         *fields],
        env=environment, check=True, capture_output=True, text=True, timeout=30,
    )
    values = result.stdout.split("\0")
    if len(values) != len(fields):
        return "Perl Config returned incomplete compiler settings"

    config = dict(zip(fields, values))
    commands = {}
    for field in fields[:4]:
        # Config documents ':' when ar indexes archives without a separate
        # ranlib invocation. It names no external executable in that case.
        if field == "ranlib" and config[field] == ":":
            continue
        command = shlex.split(config[field])
        if not command:
            return f"Perl Config {field} has no command"
        selected = shutil.which(command[0], path=environment["PATH"])
        if selected is None or not is_inside(selected, roots):
            return f"Perl Config {field} leaves exported tier: {command[0]}"
        command[0] = selected
        commands[field] = command
        if field != "cc":
            expected = Path(packages["binutils"]) / "bin" / field
            if Path(selected).resolve(strict=True) != expected.resolve(strict=True):
                return f"Perl Config {field} selects {selected}; expected {expected}"

    # Flags also retain headers and libraries. Checking just the executable
    # would accept a public compiler configured against a private sysroot.
    for field, value in config.items():
        for path in re.findall(r"/nix/store/[^\s'\",;]+", value):
            if not is_inside(path, roots):
                return f"Perl Config {field} leaves exported tier: {path}"

    for program in ("as", "ld"):
        result = run(
            commands["cc"] + [f"-print-prog-name={program}"],
            env=environment, check=True, capture_output=True, text=True, timeout=30,
        )
        selected = Path(result.stdout.strip())
        expected = Path(packages["binutils"]) / "bin" / program
        if not selected.is_absolute() or selected.resolve(strict=True) != expected.resolve(strict=True):
            return f"Perl compiler selects {selected}; expected {expected}"
    return None


def inspect_perl_compiler(executable, directory, environment, run=subprocess.run):
    """Checks Perl's installed build configuration and filesystem behavior."""
    source = Path(directory) / "perl-boundary.c"
    object_file = Path(directory) / "perl-boundary.o"
    program = Path(directory) / "perl-boundary"
    source.write_text(
        '#include "EXTERN.h"\n#include "perl.h"\n'
        '#include <resolv.h>\n#include <string.h>\n\n'
        'int main(void) {\n'
        '    struct __res_state resolver;\n\n'
        '    memset(&resolver, 0, sizeof(resolver));\n'
        '    if (res_ninit(&resolver) != 0) {\n'
        '        return 1;\n'
        '    }\n'
        '    res_nclose(&resolver);\n'
        '    return 0;\n'
        '}\n'
    )
    script = (
        'my $expected = $ARGV[3];\n'
        'for my $cwd (Cwd::cwd(), Cwd::getcwd()) {\n'
        '    die "Perl returned an incorrect working directory"\n'
        '        unless defined($cwd) && $cwd eq $expected;\n'
        '}\n\n'
        'my $builder = ExtUtils::CBuilder->new(quiet => 1);\n'
        '$builder->compile('
        'source => $ARGV[0], object_file => $ARGV[1]);\n'
        '$builder->link_executable(objects => $ARGV[1], exe_file => $ARGV[2]);\n\n'
        'my $removed = "$expected/removed-cwd";\n'
        'mkdir($removed) or die "mkdir: $!";\n'
        'chdir($removed) or die "chdir: $!";\n'
        'rmdir($removed) or die "rmdir: $!";\n'
        'my $missing = Cwd::getcwd();\n'
        'die "Perl fabricated a working directory after removal"\n'
        '    if defined($missing) && length($missing);\n'
        'chdir($expected) or die "restore directory: $!";\n'
    )
    run(
        [str(executable), "-MCwd", "-MExtUtils::CBuilder", "-e", script,
         str(source), str(object_file), str(program), str(Path(directory).resolve())],
        cwd=directory, env=environment, check=True, capture_output=True,
        text=True, timeout=60,
    )
    if not object_file.is_file() or object_file.stat().st_size == 0:
        return "Perl's installed compiler configuration did not produce an object"

    # Resolver initialization and cleanup need no DNS query. This catches the
    # old link workaround that replaced the cleanup function with address zero.
    run(
        [str(program)], cwd=directory, env=environment, check=True,
        capture_output=True, text=True, timeout=30,
    )
    return None


def inspect_runtime(
    name, packages, roots, syscall_source, readelf, cxx_source, reject,
    default_library_paths, emulator=None, run=subprocess.run, is_inside=_default_inside,
):
    """Checks recipe execution and the C/C++ header and library contracts."""
    if syscall_source is None and cxx_source is None:
        return

    with tempfile.TemporaryDirectory(prefix="aos-toolchain-contracts-") as directory:
        environment = {
            "PATH": os.pathsep.join(str(root / "bin") for root in roots),
            "LC_ALL": "C",
            "TMPDIR": directory,
        }
        if all(tool in packages for tool in ("gnumake", "coreutils", "bash")):
            try:
                reason = inspect_recipe_shell(packages, directory, environment, emulator, run=run)
                if reason:
                    reject(packages["gnumake"], reason)
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                reject(packages["gnumake"], f"cannot establish Make recipe shell: {error}")
        else:
            reject(name, "runtime probes require gnumake, coreutils, and bash exports")

        if "perl" in packages:
            perl = Path(packages["perl"]) / "bin/perl"
            try:
                reason = inspect_perl_config(
                    perl, packages, roots, environment, run=run, is_inside=is_inside,
                )
                if reason:
                    reject(perl, reason)
                reason = inspect_perl_compiler(perl, directory, environment, run=run)
                if reason:
                    reject(perl, reason)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                detail = getattr(error, "stderr", "") or str(error)
                reject(perl, f"installed Perl compiler contract failed: {detail}")

        libc_tools = packages.get("glibc.bin", packages.get("glibc"))
        if libc_tools is not None:
            mtrace = Path(libc_tools) / "bin/mtrace"
            if mtrace.exists():
                try:
                    reason = inspect_mtrace(mtrace, directory, environment, run=run)
                    if reason:
                        reject(mtrace, reason)
                except (OSError, subprocess.SubprocessError) as error:
                    reject(mtrace, f"cannot execute mtrace contract: {error}")

        probes = []
        if syscall_source is not None:
            probes.append(("gcc", syscall_source, "syscall contract"))
        if cxx_source is not None and name not in C_ONLY_TIERS:
            probes.append(("g++", cxx_source, "C++ header/runtime contract"))

        glibc = packages.get("glibc")
        dynamic_loader_available = glibc is not None and any(
            (Path(glibc) / "lib").glob("ld*.so*")
        )
        for driver, source, description in probes:
            compiler = Path(packages["gcc"]) / "bin" / driver
            for dynamic in (False, True):
                if dynamic and not dynamic_loader_available:
                    continue
                try:
                    run_compiled_probe(
                        compiler, source, directory, environment, roots, readelf,
                        default_library_paths, dynamic, run=run, is_inside=is_inside,
                    )
                except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                    detail = getattr(error, "stderr", "") or str(error)
                    mode = "dynamic" if dynamic else "static"
                    reject(compiler, f"{description} {mode} probe failed: {detail}")
