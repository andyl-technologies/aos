"""Checks launcher isolation and cache policy without invoking a compiler."""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest


LAUNCHER = Path(__file__).resolve().parents[1] / "launcher.py"


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.capture = self.root / "invocation.json"
        bazel = self.root / "bazel"
        bazel.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "if sys.argv[1:] == ['--version']:\n"
            "    print('bazel 9.2.0- (@non-git)')\n"
            "    raise SystemExit(0)\n"
            f"Path({str(self.capture)!r}).write_text(json.dumps({{'args': sys.argv[1:], 'env': dict(os.environ)}}))\n"
        )
        bazel.chmod(0o755)
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps({
            "bazel": str(bazel), "jdk": "/declared/jdk", "bash": "/declared/bash",
            "bazel_version": "9.2.0",
            "path": "/declared/tools", "jobs": 2,
            "registry": "/declared/offline-registry",
            "modules": {"rules_rust": "/declared/rules_rust"},
            "repositories": {"aos_tools": "/declared/toolchains"},
        }))

    def invoke(self, arguments, options=(), extra_env=None, unset_env=()):
        environment = dict(os.environ) | {
            "RUSTFLAGS": "ambient flags", "LD_LIBRARY_PATH": "/ambient/libraries",
            "CARGO_HOME": "/ambient/cargo", "EXAMPLE_CREDENTIAL": "private",
        }
        for name in unset_env:
            environment.pop(name, None)
        if extra_env:
            environment.update(extra_env)
        return subprocess.run([
            sys.executable, str(LAUNCHER), "--config", str(self.config),
            "--workspace", str(self.root), "--output-base", str(self.root / "output"),
            *options, "--", *arguments,
        ], env=environment, capture_output=True, text=True)

    def write_config(self, **overrides):
        data = json.loads(self.config.read_text())
        data.update(overrides)
        self.config.write_text(json.dumps(data))

    def test_uncached_build_is_isolated_and_cannot_enable_downloads(self):
        result = self.invoke(["build", "//:example", "--repository_disable_download=false"])
        self.assertEqual(result.returncode, 0, result.stderr)
        invocation = json.loads(self.capture.read_text())

        for variable in ["RUSTFLAGS", "LD_LIBRARY_PATH", "CARGO_HOME", "EXAMPLE_CREDENTIAL"]:
            self.assertNotIn(variable, invocation["env"])
        self.assertEqual(invocation["env"]["PATH"], "/declared/tools")
        arguments = invocation["args"]
        self.assertGreater(arguments.index("--repository_disable_download"),
                           arguments.index("--repository_disable_download=false"))
        self.assertIn("--lockfile_mode=error", arguments)
        self.assertIn("--registry=file:///declared/offline-registry", arguments)
        self.assertIn("--repo_env=BAZEL_SH=/declared/bash", arguments)
        self.assertIn("--repo_env=PATH=/declared/tools", arguments)
        self.assertIn("--incompatible_strict_action_env", arguments)
        self.assertIn("--sandbox_block_path=/bin/sh", arguments)
        self.assertIn("--sandbox_block_path=/usr/bin", arguments)
        self.assertIn("--sandbox_block_path=/usr/local/bin", arguments)
        self.assertIn("--action_env=PATH=/declared/tools", arguments)
        self.assertIn("--action_env=LANG=C", arguments)
        self.assertIn("--action_env=LC_ALL=C", arguments)
        self.assertIn("--action_env=TZ=UTC", arguments)
        self.assertIn("--action_env=SOURCE_DATE_EPOCH=1", arguments)
        self.assertIn("--host_action_env=PATH=/declared/tools", arguments)
        self.assertIn("--host_action_env=LANG=C", arguments)
        self.assertIn("--host_action_env=LC_ALL=C", arguments)
        self.assertIn("--host_action_env=TZ=UTC", arguments)
        self.assertIn("--host_action_env=SOURCE_DATE_EPOCH=1", arguments)
        self.assertIn("--disk_cache=", arguments)
        self.assertIn("--nocache_test_results", arguments)
        self.assertIn("--sandbox_default_allow_network=false", arguments)
        self.assertIn("--override_repository=aos_tools=/declared/toolchains", arguments)
        self.assertIn("--@rules_rust//rust/settings:pipelined_compilation=true", arguments)
        self.assertIn("--@rules_rust//rust/settings:clippy.toml=//tools/bazel/rules:clippy.toml", arguments)
        self.assertIn("--@rules_rust//rust/settings:rustfmt.toml=//tools/bazel/rules:rustfmt.toml", arguments)
        self.assertNotIn("--local_resources=memory=2048", arguments)
        self.assertIn("--local_resources=memory=HOST_RAM*.75", arguments)
        self.assertIn("--experimental_sandbox_async_tree_delete_idle_threads=auto", arguments)
        self.assertIn("--jobs=2", arguments)
        self.assertIn("--local_resources=cpu=2", arguments)
        self.assertIn("--host_jvm_args=-XX:ActiveProcessorCount=2", arguments)
        jvm_heap_flags = [arg for arg in arguments if arg.startswith("--host_jvm_args=-Xmx")]
        self.assertEqual(len(jvm_heap_flags), 1)
        self.assertTrue(jvm_heap_flags[0].endswith("m"))
        heap_mib = int(jvm_heap_flags[0].removeprefix("--host_jvm_args=-Xmx").removesuffix("m"))
        self.assertGreaterEqual(heap_mib, 2048)
        self.assertLessEqual(heap_mib, 16384)

    def test_dynamic_jobs_respects_nix_build_cores_without_leaking_to_env(self):
        self.write_config(jobs=None)

        result = self.invoke(["build", "//:example"], extra_env={"NIX_BUILD_CORES": "24"})
        self.assertEqual(result.returncode, 0, result.stderr)
        invocation = json.loads(self.capture.read_text())
        self.assertNotIn("NIX_BUILD_CORES", invocation["env"])
        args = invocation["args"]
        self.assertIn("--jobs=24", args)
        self.assertIn("--local_resources=cpu=24", args)
        self.assertIn("--host_jvm_args=-XX:ActiveProcessorCount=24", args)
        self.assertNotIn("--local_resources=memory=2048", args)
        self.assertIn("--local_resources=memory=HOST_RAM*.75", args)

        # NIX_BUILD_CORES=0 and unset both fall back to all host CPUs uncapped.
        expected_cpus = os.cpu_count() or 1
        expected_jvm_procs = max(1, min(expected_cpus, 64))
        for env_case in ({"NIX_BUILD_CORES": "0"}, {}):
            with self.subTest(env_case=env_case):
                result = self.invoke(
                    ["build", "//:example"],
                    extra_env=env_case,
                    unset_env=("NIX_BUILD_CORES",) if not env_case else (),
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                invocation = json.loads(self.capture.read_text())
                self.assertNotIn("NIX_BUILD_CORES", invocation["env"])
                args = invocation["args"]
                self.assertIn(f"--jobs={expected_cpus}", args)
                self.assertIn(f"--local_resources=cpu={expected_cpus}", args)
                self.assertIn(f"--host_jvm_args=-XX:ActiveProcessorCount={expected_jvm_procs}", args)

    def test_explicit_caller_jobs_flag_is_not_overridden(self):
        self.write_config(jobs=None)

        for flag in (["--jobs=8"], ["-j", "8"], ["-j8"]):
            with self.subTest(flag=flag):
                result = self.invoke(["build", *flag, "//:example"], extra_env={"NIX_BUILD_CORES": "24"})
                self.assertEqual(result.returncode, 0, result.stderr)
                args = json.loads(self.capture.read_text())["args"]
                self.assertNotIn("--jobs=24", args)
                self.assertNotIn("--local_resources=cpu=24", args)

        result = self.invoke(
            ["build", "--experimental_sandbox_async_tree_delete_idle_threads=8", "//:example"],
            extra_env={"NIX_BUILD_CORES": "24"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(self.capture.read_text())["args"]
        self.assertNotIn("--experimental_sandbox_async_tree_delete_idle_threads=auto", args)
        self.assertIn("--experimental_sandbox_async_tree_delete_idle_threads=8", args)

    def test_nix_sandbox_reuses_network_namespace_while_blocking_host_tools(self):
        result = self.invoke(["build", "//:example"], ["--nix-sandbox"])
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = json.loads(self.capture.read_text())["args"]
        self.assertIn("--repository_disable_download", arguments)
        self.assertIn("--sandbox_default_allow_network=true", arguments)
        self.assertIn("--sandbox_block_path=/bin/sh", arguments)
        self.assertIn("--sandbox_block_path=/usr/bin", arguments)
        self.assertIn("--sandbox_block_path=/usr/local/bin", arguments)
        self.assertIn("--repo_env=PATH=/declared/tools", arguments)
        self.assertIn("--host_action_env=SOURCE_DATE_EPOCH=1", arguments)

    def test_local_cache_policy_precedes_program_arguments(self):
        result = self.invoke(["run", "//:example", "--", "argument with spaces"],
                             ["--cache", str(self.root / "cache")])
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = json.loads(self.capture.read_text())["args"]
        self.assertLess(arguments.index(f"--disk_cache={self.root / 'cache'}"), arguments.index("--"))
        self.assertEqual(arguments[-1], "argument with spaces")

    def test_remote_cache_and_toolchain_overrides_are_rejected(self):
        for option in [
            "--remote_cache=https://example.invalid",
            "--action_env=RUSTFLAGS=bad",
            "--override_module=rules_rust=/unreviewed",
            "--repository_cache=/tmp/repo-cache",
            "--distdir=/tmp/distdir",
            "--experimental_downloader_config=/tmp/downloader.cfg",
        ]:
            with self.subTest(option=option):
                result = self.invoke(["build", "//:example", option])
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.capture.exists())

    def test_shadow_workspace_preserves_checkout_lock_and_tracks_new_files(self):
        source = self.root / "source"
        source.mkdir()
        (source / "MODULE.bazel.lock").write_text("checked-in lock")
        (source / "first.rs").write_text("first source")
        (source / ".git").write_text("private worktree metadata")
        prepared_lock = self.root / "prepared.lock"
        prepared_lock.write_text("prepared lock")
        options = ["--workspace", str(source), "--shadow-workspace", "--lock", str(prepared_lock)]

        result = self.invoke(["build", "//:example"], options)
        self.assertEqual(result.returncode, 0, result.stderr)
        shadow = self.root / "workspace"
        self.assertEqual((shadow / "MODULE.bazel.lock").read_text(), "prepared lock")
        self.assertEqual((source / "MODULE.bazel.lock").read_text(), "checked-in lock")
        self.assertFalse((shadow / ".git").exists())
        self.assertTrue((shadow / "first.rs").is_symlink())

        (source / "first.rs").unlink()
        (source / "new.rs").write_text("new source")
        result = self.invoke(["build", "//:example"], options)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((shadow / "first.rs").is_symlink())
        self.assertEqual((shadow / "new.rs").read_text(), "new source")

    def test_shadow_workspace_refuses_unmanaged_directory(self):
        shadow = self.root / "workspace"
        shadow.mkdir()
        (shadow / "precious").write_text("user content")
        lock = self.root / "prepared.lock"
        lock.write_text("lock")
        result = self.invoke(["build", "//:example"], ["--shadow-workspace", "--lock", str(lock)])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((shadow / "precious").read_text(), "user content")

    def test_remote_socket_configures_unix_cache_and_optional_exec(self):
        sock_path = self.root / "reapi.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(server.close)
        server.bind(str(sock_path))
        server.listen(1)

        result = self.invoke(["build", "//:example"], ["--remote-socket", str(sock_path)])
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(self.capture.read_text())["args"]
        self.assertIn(f"--remote_cache=unix://{sock_path.resolve()}", args)
        self.assertIn("--remote_executor=", args)
        self.assertIn("--spawn_strategy=sandboxed", args)
        self.assertNotIn("--nocache_test_results", args)

        result = self.invoke(
            ["build", "//:example"],
            ["--nix-sandbox", "--remote-socket", str(sock_path), "--remote-exec"],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(self.capture.read_text())["args"]
        self.assertIn(f"--remote_cache=unix://{sock_path.resolve()}", args)
        self.assertIn(f"--remote_executor=unix://{sock_path.resolve()}", args)
        self.assertIn("--spawn_strategy=remote,standalone", args)

    def test_remote_socket_fails_closed_when_missing_or_regular_file(self):
        missing = self.root / "missing.sock"
        result = self.invoke(["build", "//:example"], ["--remote-socket", str(missing)])
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.capture.exists())

        regular = self.root / "not-a-socket"
        regular.write_text("plain file")
        result = self.invoke(["build", "//:example"], ["--remote-socket", str(regular)])
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.capture.exists())

    def test_rust_project_output_runs_aspect_and_exports_json(self):
        spec = self.root / "sample.rust_analyzer_crate_spec.json"
        spec.write_text(json.dumps({
            "crate_id": "ID-crates/sample/src/lib.rs",
            "display_name": "sample",
            "edition": "2024",
            "crate_type": "rlib",
            "is_test": False,
            "is_workspace_member": True,
            "root_module": "__WORKSPACE__/crates/sample/src/lib.rs",
            "source": {"include_dirs": [], "exclude_dirs": []},
            "env": {},
            "deps": [],
            "aliases": {},
            "cfg": ["debug_assertions"],
            "target": "x86_64-unknown-linux-gnu",
        }))
        bazel = self.root / "bazel"
        bazel.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "if sys.argv[1:] == ['--version']:\n"
            "    print('bazel 9.2.0- (@non-git)')\n"
            "    raise SystemExit(0)\n"
            f"Path({str(self.capture)!r}).write_text(json.dumps({{'args': sys.argv[1:]}}))\n"
            "for arg in sys.argv[1:]:\n"
            "    if arg.startswith('--build_event_json_file='):\n"
            "        bep = Path(arg.split('=', 1)[1])\n"
            "        bep.write_text(\n"
            f"            json.dumps({{'id': {{'namedSet': {{'id': '1'}}}}, 'namedSetOfFiles': {{'files': [{{'name': {spec.name!r}, 'uri': {spec.as_uri()!r}}}]}}}}) + '\\n' +\n"
            "            json.dumps({'id': {'targetCompleted': {'label': '//crates/sample:sample'}}, 'completed': {'success': True, 'outputGroup': [{'name': 'rust_analyzer_crate_spec', 'fileSets': [{'id': '1'}]}]}}) + '\\n'\n"
            "        )\n"
        )
        bazel.chmod(0o755)
        out_file = self.root / "rust-project.json"
        result = self.invoke(
            ["//crates/sample:sample"],
            ["--rust-project-output", str(out_file), "--rust-project-package", "//crates/extra:all"],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(self.capture.read_text())["args"]
        self.assertIn("--aspects=@rules_rust//rust:defs.bzl%rust_analyzer_aspect", args)
        self.assertIn("//crates/extra:all", args)
        self.assertIn("//crates/sample:sample", args)

        project = json.loads(out_file.read_text())
        self.assertEqual(project["sysroot"], "/declared/toolchains")
        self.assertEqual(project["sysroot_src"], "/declared/toolchains/developer/rust-src/library")
        self.assertEqual(len(project["crates"]), 1)
        self.assertEqual(project["crates"][0]["display_name"], "sample")
        self.assertEqual(
            project["crates"][0]["root_module"],
            str((self.root / "crates/sample/src/lib.rs").resolve()),
        )


if __name__ == "__main__":
    unittest.main()
