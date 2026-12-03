"""Unit tests for rust-analyzer rust-project.json export."""

import json
from pathlib import Path
import sys
import tempfile
import unittest


METADATA = Path(__file__).resolve().parents[1] / "metadata"
sys.path.insert(0, str(METADATA))

import export_rust_project  # noqa: E402


class RustProjectExportTests(unittest.TestCase):
    def test_consolidates_specs_hydrates_env_and_resolves_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "checkout"
            execroot = root / "output/execroot/_main"
            output_base = root / "output"
            sysroot = root / "aos_tools"
            ws.mkdir(parents=True)
            (execroot / "bazel-out/k8-fastbuild/bin/crate_a").mkdir(parents=True)
            (sysroot / "developer/rust-src/library").mkdir(parents=True)

            env_file = execroot / "bazel-out/k8-fastbuild/bin/crate_a/cargo_toml_env_vars.env"
            env_file.write_text("CARGO_PKG_VERSION=0.1.0\nCARGO_PKG_NAME=crate-a\n")
            flags_file = execroot / "bazel-out/k8-fastbuild/bin/crate_a/build.flags"
            flags_file.write_text("--cfg\naos_generated_cfg\n--cfg=feature_from_bs\n")

            dep_spec = root / "dep.rust_analyzer_crate_spec.json"
            dep_spec.write_text(json.dumps({
                "crate_id": "ID-external/aos_crates/serde/src/lib.rs#out.rlib",
                "display_name": "serde",
                "edition": "2021",
                "crate_type": "rlib",
                "is_test": False,
                "is_workspace_member": False,
                "root_module": "__EXEC_ROOT__/external/aos_crates/serde/src/lib.rs",
                "source": {"include_dirs": [], "exclude_dirs": []},
                "env": {},
                "deps": [],
                "aliases": {},
                "cfg": [],
                "target": "x86_64-unknown-linux-gnu",
            }))

            proc_macro_spec = root / "macro.rust_analyzer_crate_spec.json"
            proc_macro_spec.write_text(json.dumps({
                "crate_id": "ID-external/aos_crates/serde_derive/src/lib.rs#lib.so",
                "display_name": "serde_derive",
                "edition": "2021",
                "crate_type": "proc-macro",
                "is_test": False,
                "is_workspace_member": False,
                "root_module": "__EXEC_ROOT__/external/aos_crates/serde_derive/src/lib.rs",
                "proc_macro_dylib_path": "__EXEC_ROOT__/bazel-out/k8-opt-exec/bin/libserde_derive.so",
                "source": {"include_dirs": [], "exclude_dirs": []},
                "env": {},
                "deps": [],
                "aliases": {},
                "cfg": [],
                "target": "x86_64-unknown-linux-gnu",
            }))

            lib_spec = root / "a_lib.rust_analyzer_crate_spec.json"
            lib_spec.write_text(json.dumps({
                "crate_id": "ID-crates/a/src/lib.rs",
                "display_name": "crate_a",
                "edition": "2024",
                "crate_type": "rlib",
                "is_test": False,
                "is_workspace_member": True,
                "root_module": "__WORKSPACE__/crates/a/src/lib.rs",
                "build": {"build_file": "__WORKSPACE__/crates/a/BUILD.bazel", "label": "//crates/a:crate_a"},
                "source": {"include_dirs": [], "exclude_dirs": []},
                "env": {},
                "deps": ["ID-external/aos_crates/serde/src/lib.rs#out.rlib"],
                "aliases": {},
                "cfg": ["debug_assertions"],
                "aos_rustc_env_files": ["__EXEC_ROOT__/bazel-out/k8-fastbuild/bin/crate_a/cargo_toml_env_vars.env"],
                "aos_out_dir": "__EXEC_ROOT__/bazel-out/k8-fastbuild/bin/crate_a/out_dir",
                "aos_build_script_flags": "__EXEC_ROOT__/bazel-out/k8-fastbuild/bin/crate_a/build.flags",
                "target": "x86_64-unknown-linux-gnu",
            }))

            test_spec = root / "a_test.rust_analyzer_crate_spec.json"
            test_spec.write_text(json.dumps({
                "crate_id": "ID-crates/a/src/lib.rs",
                "display_name": "crate_a",
                "edition": "2024",
                "crate_type": "bin",
                "is_test": True,
                "is_workspace_member": True,
                "root_module": "__WORKSPACE__/crates/a/src/lib.rs",
                "build": {"build_file": "__WORKSPACE__/crates/a/BUILD.bazel", "label": "//crates/a:crate_a_test"},
                "source": {"include_dirs": [], "exclude_dirs": []},
                "env": {},
                "deps": ["ID-external/aos_crates/serde_derive/src/lib.rs#lib.so"],
                "aliases": {},
                "cfg": ["test"],
                "target": "x86_64-unknown-linux-gnu",
            }))

            events = [
                {
                    "id": {"namedSet": {"id": "1"}},
                    "namedSetOfFiles": {
                        "files": [
                            {"name": p.name, "uri": p.as_uri()}
                            for p in [dep_spec, proc_macro_spec, lib_spec, test_spec]
                        ]
                    },
                },
                {
                    "id": {"targetCompleted": {"label": "//crates/a:crate_a_test"}},
                    "completed": {
                        "success": True,
                        "outputGroup": [
                            {"name": "rust_analyzer_crate_spec", "fileSets": [{"id": "1"}]}
                        ],
                    },
                },
            ]

            specs = export_rust_project.collect_spec_paths(events)
            self.assertEqual(len(specs), 4)
            project = export_rust_project.build_rust_project(
                spec_paths=specs,
                workspace=ws,
                execroot=execroot,
                output_base=output_base,
                sysroot=sysroot,
            )

            self.assertEqual(project["sysroot"], str(sysroot.resolve()))
            self.assertEqual(project["sysroot_src"], str((sysroot / "developer/rust-src/library").resolve()))
            self.assertEqual(len(project["crates"]), 3)

            by_name = {c["display_name"]: c for c in project["crates"]}
            crate_a = by_name["crate_a"]
            self.assertTrue(crate_a["is_workspace_member"])
            self.assertEqual(crate_a["root_module"], str((ws / "crates/a/src/lib.rs").resolve()))
            self.assertEqual(crate_a["env"]["CARGO_PKG_VERSION"], "0.1.0")
            self.assertEqual(
                crate_a["env"]["OUT_DIR"],
                str((execroot / "bazel-out/k8-fastbuild/bin/crate_a/out_dir").resolve()),
            )
            self.assertIn("aos_generated_cfg", crate_a["cfg"])
            self.assertIn("feature_from_bs", crate_a["cfg"])
            self.assertIn("test", crate_a["cfg"])
            self.assertEqual({d["name"] for d in crate_a["deps"]}, {"serde", "serde_derive"})
            self.assertEqual(crate_a["build"]["label"], "//crates/a:crate_a_test")

            serde_derive = by_name["serde_derive"]
            self.assertTrue(serde_derive["is_proc_macro"])
            self.assertTrue(serde_derive["proc_macro_dylib_path"].endswith("libserde_derive.so"))


if __name__ == "__main__":
    unittest.main()
