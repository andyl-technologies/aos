"""Runs Bazel with an offline AOS toolchain and an allowlisted environment.

Nix builds use a private output base. Direct development reuses only the output
base selected for that worktree/configuration; independent builds share action
results through a local disk cache or an explicitly injected local REAPI Unix
domain socket, never through shared execution trees.
"""

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import resource
import stat
import subprocess
import sys
import time


def shadow_workspace(source, output_base, lock):
    """Keeps generated locks and Bazel output links outside the source checkout."""
    destination = output_base.parent / "workspace"
    destination.mkdir(exist_ok=True)
    marker = destination / ".aos-shadow-workspace"
    if marker.exists():
        if marker.read_text() != str(source):
            raise ValueError("output base belongs to another source checkout")
    elif any(destination.iterdir()):
        raise ValueError("refusing an unmanaged development workspace")
    marker.write_text(str(source))

    excluded = {".git", ".worktrees", ".claude", ".direnv", ".agents", ".codex", "MODULE.bazel.lock"}
    entries = {
        child.name: child for child in source.iterdir()
        if child.name not in excluded and not child.name.startswith(("bazel-", "result"))
    }
    for child in destination.iterdir():
        if child.is_symlink() and child.name not in entries:
            child.unlink()
    for name, child in entries.items():
        target = destination / name
        if target.is_symlink() and target.readlink() != child:
            target.unlink()
        if not target.is_symlink():
            target.symlink_to(child, target_is_directory=child.is_dir())

    (destination / "MODULE.bazel.lock").write_bytes(lock.read_bytes())
    return destination


def resolve_jobs(config, host_env=None):
    """Selects Bazel job concurrency from config, NIX_BUILD_CORES, or host CPUs."""
    configured = config.get("jobs")
    if configured is not None:
        if isinstance(configured, bool) or not isinstance(configured, int) or configured < 1:
            raise ValueError(f"configured jobs must be a positive integer, got {configured!r}")
        return configured

    env = os.environ if host_env is None else host_env
    raw_nix_cores = env.get("NIX_BUILD_CORES", "").strip()
    if raw_nix_cores:
        try:
            nix_cores = int(raw_nix_cores)
        except ValueError:
            nix_cores = 0
        if nix_cores > 0:
            return nix_cores

    # Nix uses NIX_BUILD_CORES=0 (or unset) to request all available CPUs.
    return os.cpu_count() or 1


def resolve_jvm_heap_mib(meminfo_path=Path("/proc/meminfo")):
    """Sizes the Bazel JVM heap to ~25% of host RAM, clamped to [2 GiB, 16 GiB]."""
    try:
        for line in meminfo_path.read_text().splitlines():
            if line.startswith("MemTotal:"):
                total_kib = int(line.split()[1])
                total_mib = total_kib // 1024
                return max(2048, min(total_mib // 4, 16384))
    except (OSError, ValueError, IndexError):
        pass
    return 4096


def resolve_jvm_processors(effective_jobs):
    """Bounds JVM processor count to avoid excessive GC threads on very wide hosts."""
    return max(1, min(effective_jobs, 64))


def has_explicit_jobs_flag(bazel_arguments):
    """Returns True when the caller already passed --jobs or -j."""
    for argument in bazel_arguments:
        if argument in {"--jobs", "-j"} or argument.startswith("--jobs="):
            return True
        if argument.startswith("-j") and len(argument) > 2 and argument[2:].isdigit():
            return True
    return False


def has_explicit_memory_resource_flag(bazel_arguments):
    """Returns True when the caller explicitly configured local memory resources."""
    for index, argument in enumerate(bazel_arguments):
        if argument.startswith("--local_resources=memory="):
            return True
        if argument == "--local_resources" and index + 1 < len(bazel_arguments):
            if bazel_arguments[index + 1].startswith("memory="):
                return True
    return False


def has_explicit_sandbox_delete_threads_flag(bazel_arguments):
    """Returns True when the caller explicitly configured async sandbox tree deletion."""
    for argument in bazel_arguments:
        if argument == "--experimental_sandbox_async_tree_delete_idle_threads":
            return True
        if argument.startswith("--experimental_sandbox_async_tree_delete_idle_threads="):
            return True
    return False


def server_usage(output_base):
    """Samples the private JVM separately from the waited command-line client."""
    try:
        pid = int((output_base / "server/server.pid.txt").read_text().strip())
        process = Path("/proc") / str(pid)
        fields = (process / "stat").read_text().rsplit(") ", 1)[1].split()
        status = {}
        for line in (process / "status").read_text().splitlines():
            name, _, value = line.partition(":")
            if name in {"VmRSS", "VmHWM"}:
                status[name] = int(value.split()[0])
        ticks = os.sysconf("SC_CLK_TCK")
        return {
            "pid": pid,
            "user_seconds": int(fields[11]) / ticks,
            "system_seconds": int(fields[12]) / ticks,
            "children_user_seconds": int(fields[13]) / ticks,
            "children_system_seconds": int(fields[14]) / ticks,
            "rss_kib": status.get("VmRSS"),
            "peak_rss_kib": status.get("VmHWM"),
        }
    except (OSError, ValueError, IndexError):
        return None


FORBIDDEN_BAZEL_FLAGS = (
    "--remote_", "--remote-", "--experimental_remote_", "--override_repository",
    "--override_module", "--repo_env", "--action_env", "--host_action_env",
    "--spawn_strategy", "--strategy", "--modify_execution_info",
    "--registry", "--inject_repository", "--extra_toolchains", "--extra_execution_platforms",
    "--crosstool_top", "--host_crosstool_top", "--workspace_status_command",
    "--bes_", "--genrule_strategy", "--test_strategy",
    "--flagfile", "--flag_alias", "--default_override",
    "--dynamic_local_strategy", "--dynamic_remote_strategy", "--sandbox_add_mount_pair",
    "--sandbox_block_path",
    "--repository_cache", "--distdir", "--experimental_downloader_config",
)

SUPPORTED_BAZEL_COMMANDS = frozenset({
    "build", "test", "run", "query", "cquery", "aquery",
    "mod", "info", "clean", "version", "help", "shutdown",
})


def parse_and_validate_options(argv=None):
    """Parses CLI flags, loads launcher config, and enforces offline policy."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--workspace", required=True, type=Path)
    parser.add_argument("--output-base", required=True, type=Path)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--remote-socket", type=Path)
    parser.add_argument("--remote-exec", action="store_true")
    parser.add_argument("--batch", action=argparse.BooleanOptionalAction, default=None)
    parser.add_argument(
        "--server-idle-seconds",
        type=int,
        default=60,
        help="Bound private JVM idle time (1-3600 seconds).",
    )
    parser.add_argument("--prepare-lock", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--nix-sandbox", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--shadow-workspace", action="store_true")
    parser.add_argument("--lock", type=Path)
    parser.add_argument("--metrics", type=Path)
    parser.add_argument(
        "--rust-project-output",
        type=Path,
        help="Run rust_analyzer_aspect and write rust-project.json to this path.",
    )
    parser.add_argument(
        "--rust-project-package",
        action="append",
        default=[],
        help="Target label or pattern to include when exporting rust-project.json.",
    )
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    options = parser.parse_args(argv)

    if not 1 <= options.server_idle_seconds <= 3600:
        parser.error("private server idle time must be between 1 and 3600 seconds")
    if options.remote_exec and not options.remote_socket:
        parser.error("--remote-exec requires --remote-socket")
    if options.remote_socket:
        try:
            mode = options.remote_socket.stat().st_mode
        except OSError:
            parser.error(f"Bazel remote backend socket not found: {options.remote_socket}")
        if not stat.S_ISSOCK(mode):
            parser.error(f"Bazel remote backend path is not a Unix socket: {options.remote_socket}")

    config = json.loads(options.config.read_text())
    arguments = options.arguments
    if arguments and arguments[0] == "--":
        arguments = arguments[1:]
    if options.rust_project_package and not options.rust_project_output:
        parser.error("--rust-project-package requires --rust-project-output")

    if options.rust_project_output:
        if arguments and arguments[0] == "build":
            arguments = arguments[1:]
        rust_targets = list(options.rust_project_package) + list(arguments)
        if not rust_targets:
            rust_targets = ["//crates/..."]
        arguments = ["build", *rust_targets]
    else:
        if not arguments:
            parser.error("a Bazel command is required")
        if arguments[0] not in SUPPORTED_BAZEL_COMMANDS:
            parser.error("unsupported offline Bazel command")

    batch = config.get("batch", True) if options.batch is None else options.batch
    if arguments[0] == "shutdown" and batch:
        parser.error("shutdown requires a configuration with batch=false")

    bazel_arguments = arguments[:arguments.index("--")] if "--" in arguments else arguments
    if any(argument.startswith(FORBIDDEN_BAZEL_FLAGS) for argument in bazel_arguments):
        parser.error("toolchain/environment overrides and remote services are not supported")

    return parser, options, config, arguments, bazel_arguments, batch


def prepare_execution_env(parser, options, config):
    """Locks the output base, prepares shadow workspace/env, and verifies Bazel version."""
    output_base = options.output_base.resolve()
    output_base.mkdir(parents=True, exist_ok=True)
    # Serialize shadow-tree updates as well as Bazel itself. A lock beside the
    # output base survives `clean --expunge`, which removes the output base.
    output_lock = (output_base.parent / ".aos-launcher.lock").open("a")
    fcntl.flock(output_lock, fcntl.LOCK_EX)
    source_workspace = options.workspace.resolve()
    workspace = source_workspace
    if options.shadow_workspace:
        if not options.lock:
            output_lock.close()
            parser.error("a prepared lock is required for the development workspace")
        workspace = shadow_workspace(workspace, output_base, options.lock)

    environment = {
        "PATH": config["path"],
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "SOURCE_DATE_EPOCH": "1",
        "HOME": str(output_base / "home"),
        "TMPDIR": str(output_base / "tmp"),
        "USER": "aos-build",
    }
    for directory in (environment["HOME"], environment["TMPDIR"]):
        Path(directory).mkdir(exist_ok=True)

    version = subprocess.run(
        [config["bazel"], "--version"],
        cwd=workspace,
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )
    expected_version = re.escape(config["bazel_version"])
    if not re.fullmatch(rf"bazel {expected_version}(?:- \([^\n]*\))?\s*", version.stdout):
        output_lock.close()
        parser.error(f"expected AOS Bazel {config['bazel_version']}, got {version.stdout.strip()!r}")

    return output_base, output_lock, source_workspace, workspace, environment


def build_policy_flags(options, config, arguments, bazel_arguments, effective_jobs, output_base):
    """Constructs the offline, hermetic, and cache/REAPI Bazel command flags."""
    if arguments[0] == "shutdown":
        return [], None

    policy = [
        "--enable_bzlmod",
        "--repository_disable_download",
        "--lockfile_mode=update" if options.prepare_lock else "--lockfile_mode=error",
        f"--registry=file://{config['registry']}",
        "--repo_env=BAZEL_DO_NOT_DETECT_CPP_TOOLCHAIN=1",
        f"--repo_env=BAZEL_SH={config['bash']}",
        f"--repo_env=PATH={config['path']}",
    ]
    for name, path in sorted(config["modules"].items()):
        policy.append(f"--override_module={name}={path}")
    for name, path in sorted(config["repositories"].items()):
        policy.append(f"--override_repository={name}={path}")

    rust_project_bep = None
    if arguments[0] not in {"build", "test", "run", "cquery", "aquery"}:
        return policy, rust_project_bep

    if options.remote_socket:
        socket_uri = f"unix://{options.remote_socket.resolve()}"
        remote_flags = [
            f"--remote_cache={socket_uri}",
            "--remote_download_outputs=toplevel",
        ]
        if options.remote_exec:
            remote_flags.extend([
                f"--remote_executor={socket_uri}",
                "--spawn_strategy=remote,standalone"
                if options.nix_sandbox
                else "--spawn_strategy=remote,sandboxed",
            ])
        else:
            remote_flags.extend(["--remote_executor=", "--spawn_strategy=sandboxed"])
    else:
        remote_flags = [
            "--spawn_strategy=sandboxed",
            "--remote_cache=",
            "--remote_executor=",
        ]

    policy.extend([
        "--incompatible_strict_action_env",
        "--stamp=false",
        "--sandbox_block_path=/bin/sh",
        "--sandbox_block_path=/usr/bin",
        "--sandbox_block_path=/usr/local/bin",
        # Nix already isolates the network. Reusing that namespace also
        # avoids Bazel trying to mount sysfs at /sys, absent inside Nix.
        "--sandbox_default_allow_network=true"
        if options.nix_sandbox
        else "--sandbox_default_allow_network=false",
        f"--action_env=PATH={config['path']}",
        "--action_env=LANG=C",
        "--action_env=LC_ALL=C",
        "--action_env=TZ=UTC",
        "--action_env=SOURCE_DATE_EPOCH=1",
        f"--host_action_env=PATH={config['path']}",
        "--host_action_env=LANG=C",
        "--host_action_env=LC_ALL=C",
        "--host_action_env=TZ=UTC",
        "--host_action_env=SOURCE_DATE_EPOCH=1",
        "--test_output=errors",
        f"--shell_executable={config['bash']}",
        *remote_flags,
    ])
    if not has_explicit_jobs_flag(bazel_arguments):
        policy.extend([
            f"--jobs={effective_jobs}",
            f"--local_resources=cpu={effective_jobs}",
        ])
    if not has_explicit_memory_resource_flag(bazel_arguments):
        policy.append("--local_resources=memory=HOST_RAM*.75")
    if not has_explicit_sandbox_delete_threads_flag(bazel_arguments):
        policy.append("--experimental_sandbox_async_tree_delete_idle_threads=auto")
    policy.append(f"--disk_cache={options.cache.resolve()}" if options.cache else "--disk_cache=")
    if "rules_rust" in config["modules"]:
        policy.extend([
            "--@rules_rust//rust/settings:pipelined_compilation=true",
            "--@rules_rust//rust/settings:clippy.toml=//tools/bazel/rules:clippy.toml",
            "--@rules_rust//rust/settings:rustfmt.toml=//tools/bazel/rules:rustfmt.toml",
        ])
    if options.rust_project_output:
        rust_project_bep = output_base / "tmp/rust-project-events.json"
        policy.extend([
            "--aspects=@rules_rust//rust:defs.bzl%rust_analyzer_aspect",
            "--output_groups=rust_analyzer_crate_spec,rust_analyzer_proc_macro_dylib,rust_analyzer_src,rust_generated_srcs",
            f"--build_event_json_file={rust_project_bep}",
        ])
    if not options.cache and not options.remote_socket:
        policy.append("--nocache_test_results")

    return policy, rust_project_bep


def export_rust_project(parser, options, config, source_workspace, output_base, rust_project_bep, environment):
    """Invokes export_rust_project.py to materialize rust-project.json from BEP."""
    exporter = Path(__file__).resolve().parent / "metadata/export_rust_project.py"
    if not exporter.is_file():
        exporter = source_workspace / "tools/bazel/metadata/export_rust_project.py"
    if not exporter.is_file():
        parser.error(f"rust-project exporter not found: {exporter}")
    return subprocess.call(
        [
            sys.executable,
            str(exporter),
            "--events",
            str(rust_project_bep),
            "--workspace",
            str(source_workspace),
            "--execroot",
            str(output_base / "execroot/_main"),
            "--output-base",
            str(output_base),
            "--sysroot",
            config["repositories"]["aos_tools"],
            "--output",
            str(options.rust_project_output),
        ],
        cwd=source_workspace,
        env=environment,
    )


def write_metrics(
    options,
    config,
    output_base,
    batch,
    command,
    started_ns,
    started,
    before,
    after,
    server_before,
):
    """Writes launcher execution timing and resource usage JSON metrics."""
    options.metrics.write_text(json.dumps({
        "schema_version": 1,
        "started_unix_ns": started_ns,
        "finished_unix_ns": time.time_ns(),
        "wall_seconds": time.monotonic() - started,
        "user_seconds": after.ru_utime - before.ru_utime,
        "system_seconds": after.ru_stime - before.ru_stime,
        "peak_rss_kib": after.ru_maxrss,
        "server_before": server_before,
        "server_after": server_usage(output_base) if not batch else None,
        "output_base": str(output_base),
        "disk_cache": str(options.cache) if options.cache else None,
        "remote_socket": str(options.remote_socket) if options.remote_socket else None,
        "remote_exec": options.remote_exec,
        "bazel_version": config["bazel_version"],
        "command": command,
    }, indent=2, sort_keys=True) + "\n")


def main():
    parser, options, config, arguments, bazel_arguments, batch = parse_and_validate_options()

    # Resolve host parallelism before constructing the sanitized Bazel env so
    # NIX_BUILD_CORES never leaks into action/repository cache keys.
    try:
        effective_jobs = resolve_jobs(config)
    except ValueError as error:
        parser.error(str(error))
    jvm_heap_mib = resolve_jvm_heap_mib()
    jvm_processors = resolve_jvm_processors(effective_jobs)

    output_base, output_lock, source_workspace, workspace, environment = prepare_execution_env(
        parser, options, config
    )
    policy, rust_project_bep = build_policy_flags(
        options, config, arguments, bazel_arguments, effective_jobs, output_base
    )

    if "--" in arguments:
        split = arguments.index("--")
        arguments = arguments[:split] + policy + arguments[split:]
    else:
        arguments += policy

    command = (
        [config["bazel"]]
        + (["--batch"] if batch else [f"--max_idle_secs={options.server_idle_seconds}"])
        + [
            f"--host_jvm_args=-Xmx{jvm_heap_mib}m",
            f"--host_jvm_args=-XX:ActiveProcessorCount={jvm_processors}",
            f"--output_base={output_base}",
            f"--output_user_root={output_base / 'user'}",
            f"--server_javabase={config['jdk']}",
            "--host_jvm_args=-Dfile.encoding=UTF-8",
            "--nosystem_rc",
            "--nohome_rc",
            "--noworkspace_rc",
        ]
        + arguments
    )

    started_ns = time.time_ns()
    started = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    server_before = server_usage(output_base) if not batch else None
    try:
        status = subprocess.call(command, cwd=workspace, env=environment)
        if status == 0 and options.rust_project_output:
            status = export_rust_project(
                parser, options, config, source_workspace, output_base, rust_project_bep, environment
            )
    finally:
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        if options.metrics:
            write_metrics(
                options, config, output_base, batch, command,
                started_ns, started, before, after, server_before,
            )
        output_lock.close()
    raise SystemExit(status)


if __name__ == "__main__":
    main()
