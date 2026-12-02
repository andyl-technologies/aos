"""Unit tests for the offline single-repository Cargo-to-Bazel renderer."""

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "metadata"))
import render_cargo_deps


class RenderCargoDepsTests(unittest.TestCase):
    def test_rewrite_bazel_text_collapses_external_repos_and_adds_license_tag(self):
        sample = (
            'rust_library(\n'
            '    name = "serde_json",\n'
            '    deps = [\n'
            '        "@aos_crates__itoa-1.0.18//:itoa",\n'
            '        "@aos_crates__serde-1.0.228//:serde",\n'
            '    ],\n'
            '    tags = [\n'
            '        "cargo-bazel",\n'
            '    ],\n'
            ')\n'
        )
        rewritten = render_cargo_deps.rewrite_bazel_text(sample, "aos_crates", "apache-host")
        self.assertIn('"//crates/itoa-1.0.18:itoa"', rewritten)
        self.assertIn('"//crates/serde-1.0.228:serde"', rewritten)
        self.assertNotIn("@aos_crates__", rewritten)
        self.assertIn('"aos-license:apache-host"', rewritten)

    def test_materialize_crate_sources_strips_root_and_nested_bazel_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "vendor-crate"
            (src / "src").mkdir(parents=True)
            (src / "nested").mkdir(parents=True)
            (src / "Cargo.toml").write_text("[package]\nname = 'demo'\n")
            (src / "src/lib.rs").write_text("pub fn ok() -> u32 { 1 }\n")
            (src / "BUILD.bazel").write_text("# upstream build file\n")
            (src / "nested/BUILD").write_text("# nested upstream build file\n")
            (src / "nested/data.txt").write_text("keep\n")

            dest = root / "out-crate"
            render_cargo_deps.materialize_crate_sources(src, dest)
            self.assertTrue((dest / "Cargo.toml").exists())
            self.assertTrue((dest / "src/lib.rs").exists())
            self.assertTrue((dest / "nested/data.txt").exists())
            self.assertFalse((dest / "BUILD.bazel").exists())
            self.assertFalse((dest / "nested/BUILD").exists())

    def test_find_vendored_crate_dir_supports_registry_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            vendor = Path(tmp)
            crate_dir = vendor / "source-registry-0/serde-1.0.228"
            crate_dir.mkdir(parents=True)
            found = render_cargo_deps.find_vendored_crate_dir(vendor, "serde-1.0.228")
            self.assertEqual(found, crate_dir)

    def test_find_vendored_crate_dir_supports_unversioned_cargo_vendor_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            vendor = Path(tmp)
            crate_dir = vendor / "anyhow"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text('[package]\nname = "anyhow"\nversion = "1.0.104"\n')
            found = render_cargo_deps.find_vendored_crate_dir(vendor, "anyhow-1.0.104")
            self.assertEqual(found, crate_dir)
            with self.assertRaises(FileNotFoundError):
                render_cargo_deps.find_vendored_crate_dir(vendor, "anyhow-2.0.0")

    def test_rewrite_bazel_text_rewrites_build_metadata_crate_labels(self):
        sample = 'deps = ["@aos_crates__libgit2-sys-0.18.8-1.9.7//:libgit2_sys"]\n'
        rewritten = render_cargo_deps.rewrite_bazel_text(sample, "aos_crates", None)
        self.assertEqual(
            rewritten,
            'deps = ["//crates/libgit2-sys-0.18.8-1.9.7:libgit2_sys"]\n',
        )

    def test_classify_spdx_license_domain_and_transitive_promotion(self):
        self.assertEqual(
            render_cargo_deps.classify_spdx_license_domain("MIT OR Apache-2.0"),
            "permissive-protocol",
        )
        self.assertEqual(
            render_cargo_deps.classify_spdx_license_domain("(MIT OR Apache-2.0) AND Unicode-3.0"),
            "permissive-protocol",
        )
        self.assertEqual(
            render_cargo_deps.classify_spdx_license_domain(
                "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"
            ),
            "permissive-protocol",
        )
        self.assertEqual(
            render_cargo_deps.classify_spdx_license_domain("Apache-2.0"),
            "apache-host",
        )
        self.assertEqual(
            render_cargo_deps.classify_spdx_license_domain("MIT AND Apache-2.0"),
            "apache-host",
        )
        self.assertEqual(
            render_cargo_deps.classify_spdx_license_domain(
                "ISC AND (Apache-2.0 OR ISC) AND Apache-2.0"
            ),
            "apache-host",
        )
        self.assertEqual(
            render_cargo_deps.classify_spdx_license_domain("Apache-2.0 WITH LLVM-exception"),
            "apache-host",
        )
        self.assertEqual(
            render_cargo_deps.classify_spdx_license_domain("(MIT OR"),
            "apache-host",
        )
        self.assertEqual(
            render_cargo_deps.classify_spdx_license_domain(None),
            "apache-host",
        )

        domains = render_cargo_deps.resolve_spdx_crate_domains(
            {
                "leaf-permissive-1.0.0": ("MIT OR Apache-2.0", 'deps = []\n'),
                "apache-only-1.0.0": ("Apache-2.0", 'deps = []\n'),
                "bridge-1.0.0": ("MIT", 'deps = ["//crates/apache-only-1.0.0:apache_only"]\n'),
                "native-1.0.0": ("MIT", 'link_deps = ["@aos_native//:openssl"]\n'),
            }
        )
        self.assertEqual(domains["leaf-permissive-1.0.0"], "permissive-protocol")
        self.assertEqual(domains["apache-only-1.0.0"], "apache-host")
        self.assertEqual(domains["bridge-1.0.0"], "apache-host")
        self.assertEqual(domains["native-1.0.0"], "apache-host")


if __name__ == "__main__":
    unittest.main()
