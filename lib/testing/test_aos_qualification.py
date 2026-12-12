"""Unit tests for shared aos_qualification NAR and scenario helpers."""

from __future__ import annotations

import base64
import hashlib
import io
import os
import pathlib
import struct
import tempfile
import unittest
from unittest import mock

from aos_qualification.ability import check_detail as ability_check_detail
from aos_qualification.ability.artifact_validation import ArtifactValidationMixin
from aos_qualification.ability.cohort_validation import CohortValidationMixin
from aos_qualification.ability.predecessor_binding import PredecessorBindingMixin
from aos_qualification.ability.validation import ValidationMixin
from aos_qualification.package_closure import validate_permissions
from aos_qualification.package_probe import validate_profile_outputs
from aos_qualification.common import (
    MAX_I_JSON_INTEGER,
    ascii_hex_digest,
    canonical,
    canonical_ascii,
    decode_strict_json,
    digest,
    raw_hex_digest,
    read_unique_json,
    sha256_bytes,
    strict_canonical,
    strict_digest,
    unique_object,
    validate_json_value,
    write_strict_canonical,
)
from aos_qualification.image import CHECK_DETAILS as IMAGE_CHECK_DETAILS
from aos_qualification.nar import (
    EXPORT_MAGIC,
    NIX_BASE32,
    NarInfo,
    canonical_sha256,
    decode_nix_base32,
    one,
    resolve_nar_closure,
    write_export_trailer,
    write_nix_string,
)
from aos_qualification.scenario import (
    build_scenario_report,
    index_manifest_artifacts,
    validate_downloaded_object,
    validate_manifest_binding,
    validate_staging_hub_url,
)


def encode_nix_base32(raw: bytes) -> str:
    """Encodes bytes into Nix's reverse-digit base32 representation for tests."""

    length = (len(raw) * 8 - 1) // 5 + 1
    chars: list[str] = []
    for index in range(length - 1, -1, -1):
        bit = index * 5
        byte_index, shift = divmod(bit, 8)
        value = raw[byte_index] >> shift
        if byte_index + 1 < len(raw) and shift > 3:
            value |= raw[byte_index + 1] << (8 - shift)
        chars.append(NIX_BASE32[value & 0x1F])
    return "".join(chars)


class NarHelperTests(unittest.TestCase):
    def test_canonical_sha256_accepts_hex_sri_and_nix_base32(self) -> None:
        raw = hashlib.sha256(b"aos-qualification-nar").digest()
        expected = "sha256:" + raw.hex()
        sri = "sha256-" + base64.b64encode(raw).decode("ascii")
        nix32 = "sha256:" + encode_nix_base32(raw)

        self.assertEqual(canonical_sha256(expected), expected)
        self.assertEqual(canonical_sha256(sri), expected)
        self.assertEqual(canonical_sha256(nix32), expected)
        self.assertEqual(decode_nix_base32(encode_nix_base32(raw)), raw)

    def test_canonical_sha256_rejects_malformed_values(self) -> None:
        for bad in ("md5:1234", "sha256:abcd", "sha256-not!valid", "sha256:" + "e" * 52):
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                canonical_sha256(bad)

    def test_write_export_trailer_alignment_and_fields(self) -> None:
        buf = io.BytesIO()
        store_path = "/nix/store/" + "0" * 32 + "-demo"
        write_export_trailer(buf, store_path, [store_path], "")
        data = buf.getvalue()
        magic = struct.unpack_from("<Q", data, 0)[0]
        self.assertEqual(magic, EXPORT_MAGIC)
        self.assertEqual(len(data) % 8, 0)

        str_buf = io.BytesIO()
        write_nix_string(str_buf, "abc")
        self.assertEqual(str_buf.getvalue(), struct.pack("<Q", 3) + b"abc\0\0\0\0\0")

    def test_narinfo_parse_and_resolve_closure(self) -> None:
        raw_hash = "sha256:" + hashlib.sha256(b"payload").hexdigest()
        store_path = "/nix/store/" + "a" * 32 + "-pkg"
        with tempfile.TemporaryDirectory() as tmp:
            narinfo_path = pathlib.Path(tmp) / "pkg.narinfo"
            narinfo_path.write_text(
                "\n".join(
                    [
                        f"StorePath: {store_path}",
                        f"NarHash: {raw_hash}",
                        "NarSize: 128",
                        f"References: {'a' * 32}-pkg",
                        "Deriver: unknown-deriver",
                        "Compression: zstd",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            info = NarInfo.parse(narinfo_path)
            self.assertEqual(info.store_path, store_path)
            self.assertEqual(info.nar_size, 128)
            self.assertEqual(info.references, (store_path,))
            self.assertIsNone(info.deriver)

            artifacts = {
                "nar": {
                    "id": "nar",
                    "media_type": "application/x-nix-nar",
                    "compression": "zstd",
                    "store_path": store_path,
                    "relationships": [
                        {"relation": "authenticated-by", "target": "info"},
                        {"relation": "contains", "target": "nar"},
                    ],
                },
                "info": {"id": "info", "kind": "nar-info"},
            }
            infos, ids = resolve_nar_closure(
                artifacts,
                {"info": str(narinfo_path), "nar": str(narinfo_path)},
                ["nar"],
                allow_self_reference=True,
            )
            self.assertEqual(list(infos), [store_path])
            self.assertEqual(ids[store_path], "nar")

    def test_one_rejects_empty_or_multiple(self) -> None:
        self.assertEqual(one(["x"], "item"), "x")
        with self.assertRaises(RuntimeError):
            one([], "item")
        with self.assertRaises(RuntimeError):
            one(["x", "y"], "item")


class ScenarioHelperTests(unittest.TestCase):
    def test_validate_staging_hub_url(self) -> None:
        self.assertEqual(
            validate_staging_hub_url("https://staging.example.test/", "andyl/main"),
            ("andyl", "https://staging.example.test/andyl/main/"),
        )
        self.assertEqual(
            validate_staging_hub_url("https://staging.example.test", "acme/prod"),
            ("acme-prod", "https://staging.example.test/acme/prod/"),
        )
        for bad_url in (
            "http://staging.example.test",
            "https://user:pass@staging.example.test",
            "https://staging.example.test/extra",
            "https://staging.example.test?q=1",
        ):
            with self.subTest(bad_url=bad_url), self.assertRaises(RuntimeError):
                validate_staging_hub_url(bad_url, "andyl/main")

    def test_manifest_binding_and_object_validation(self) -> None:
        payload = {
            "registry": "andyl/main",
            "release_id": "rel-1",
            "artifacts": [{"id": "a1", "size_bytes": 5, "sha256": ""}],
        }
        payload_digest = digest("aos.release.manifest/v1", payload)
        manifest = {"payload": payload, "payload_digest": payload_digest}

        self.assertIs(
            validate_manifest_binding(
                manifest,
                expected_registry="andyl/main",
                expected_release_id="rel-1",
                expected_digest=payload_digest,
                label="mismatch",
                verify_payload_digest=True,
            ),
            payload,
        )
        self.assertEqual(list(index_manifest_artifacts(manifest)), ["a1"])

        with tempfile.TemporaryDirectory() as tmp:
            obj = pathlib.Path(tmp) / "obj.bin"
            obj.write_bytes(b"hello")
            artifact = {
                "id": "a1",
                "size_bytes": 5,
                "sha256": "sha256:" + hashlib.sha256(b"hello").hexdigest(),
            }
            self.assertEqual(validate_downloaded_object({"a1": str(obj)}, artifact), obj)
            with self.assertRaises(RuntimeError):
                validate_downloaded_object(
                    {"a1": str(obj)}, {**artifact, "size_bytes": 6}
                )

    def test_build_scenario_report_envelope(self) -> None:
        request = {
            "registry": "andyl/main",
            "release_id": "rel-1",
            "staging_receipt_digest": "sha256:" + "0" * 64,
            "manifest_digest": "sha256:" + "1" * 64,
        }
        case = {"id": "case-1"}
        report = build_scenario_report(
            request=request,
            case=case,
            started_at="2026-01-01T00:00:00Z",
            finished_at="2026-01-01T00:00:05Z",
            observed_seconds=5,
            checks={"c": {"passed": True, "detail": "ok"}},
            operations={"runs": 1},
            environment={"platform": "x86_64-linux"},
            extra={"custom": True},
        )
        self.assertEqual(
            report["schema_version"], "aos.release.qualification-scenario-report/v1"
        )
        self.assertEqual(
            report["case_digest"], digest("aos.release.qualification-case/v2", case)
        )
        self.assertTrue(report["custom"])


class CommonAndSubpackageTests(unittest.TestCase):
    def test_unique_object_and_read_unique_json(self) -> None:
        self.assertEqual(unique_object([("a", 1), ("b", 2)]), {"a": 1, "b": 2})
        with self.assertRaises(ValueError):
            unique_object([("a", 1), ("a", 2)], error_type=ValueError, label="doc")

        with tempfile.TemporaryDirectory() as tmp:
            doc = pathlib.Path(tmp) / "doc.json"
            doc.write_text('{"k": 1, "k": 2}', encoding="utf-8")
            with self.assertRaises(RuntimeError):
                read_unique_json(doc, label="doc")

            ok_doc = pathlib.Path(tmp) / "ok.json"
            ok_doc.write_text('{"k": 1}', encoding="utf-8")
            self.assertEqual(read_unique_json(ok_doc, max_bytes=64), {"k": 1})
            with self.assertRaises(RuntimeError):
                read_unique_json(ok_doc, max_bytes=2)

            link = pathlib.Path(tmp) / "link.json"
            link.symlink_to(ok_doc)
            with self.assertRaises(ValueError):
                read_unique_json(
                    link,
                    error_type=ValueError,
                    no_follow_symlink=True,
                )

    def test_strict_json_validation_and_digests(self) -> None:
        self.assertEqual(decode_strict_json(b'{"a":1}', "sample"), {"a": 1})
        with self.assertRaises(RuntimeError):
            decode_strict_json(b'{"a":1.5}', "float")
        with self.assertRaises(RuntimeError):
            decode_strict_json(b'{"a":1,"a":2}', "dup")
        with self.assertRaises(RuntimeError):
            validate_json_value(MAX_I_JSON_INTEGER + 1)

        self.assertEqual(
            sha256_bytes(b"abc"),
            "sha256:" + hashlib.sha256(b"abc").hexdigest(),
        )
        self.assertEqual(
            raw_hex_digest({"b": 1, "a": 2}, ensure_ascii=True, trailing_newline=True),
            hashlib.sha256(
                canonical({"b": 1, "a": 2}, ensure_ascii=True, trailing_newline=True)
            ).hexdigest(),
        )
        self.assertEqual(
            canonical_ascii({"u": "\u00e9"}, trailing_newline=True),
            b'{"u":"\\u00e9"}\n',
        )
        self.assertEqual(
            ascii_hex_digest({"b": 1, "a": 2}, trailing_newline=True),
            raw_hex_digest({"b": 1, "a": 2}, ensure_ascii=True, trailing_newline=True),
        )
        self.assertEqual(strict_canonical({"b": 1, "a": 2}), b'{"a":2,"b":1}')
        self.assertEqual(
            strict_digest("aos.test/v1", {"a": 1}),
            digest("aos.test/v1", {"a": 1}),
        )
        with self.assertRaises(RuntimeError):
            strict_canonical({"x": 1.5})
        with self.assertRaises(RuntimeError):
            strict_digest("aos.test/v1", {"x": MAX_I_JSON_INTEGER + 1})
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "out.json"
            write_strict_canonical(out, {"b": 1, "a": 2})
            self.assertEqual(out.read_bytes(), b'{"a":2,"b":1}\n')

    def test_image_and_ability_subpackages_expose_checks(self) -> None:
        self.assertIn("uefi-boot", IMAGE_CHECK_DETAILS)
        self.assertIn("authenticated", ability_check_detail("native-adapter-matrix"))
        self.assertIn(
            "container execution surface",
            ability_check_detail("container-execution-surface-v1-sha256-abc"),
        )

    def test_ability_validation_facade_composes_focused_mixins(self) -> None:
        self.assertTrue(issubclass(ValidationMixin, CohortValidationMixin))
        self.assertTrue(issubclass(ValidationMixin, PredecessorBindingMixin))
        self.assertTrue(issubclass(ValidationMixin, ArtifactValidationMixin))
        for method in (
            "_validate_cohort",
            "validate_inputs",
            "_bind_predecessor_image",
            "_prepare_candidate_evaluations",
            "native_adapter_package_subject",
            "_validate_image_controls",
            "_bind_published_package_outputs",
        ):
            self.assertTrue(hasattr(ValidationMixin, method), method)

    def test_package_closure_validate_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "pkg"
            root.mkdir(mode=0o755)
            artifact = root / "tool"
            artifact.write_text("ok", encoding="utf-8")
            artifact.chmod(0o555)
            validate_permissions({"out": str(root)})

            artifact.chmod(0o775)
            with self.assertRaises(RuntimeError):
                validate_permissions({"out": str(root)})

    def test_package_probe_validate_profile_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            store_out = tmp_path / ("a" * 32 + "-demo")
            store_out.mkdir()
            profile_root = tmp_path / "profiles"
            user_dir = profile_root / "per-user" / "tester"
            gen_dir = user_dir / "gen-1"
            (gen_dir / "usr").mkdir(parents=True)
            (user_dir / "current").symlink_to("gen-1")
            (gen_dir / "usr" / ("a" * 32)).symlink_to(store_out)

            env = {"AOS_PROFILE_ROOT": str(profile_root), "USER": "tester"}
            with mock.patch.dict(os.environ, env, clear=False):
                self.assertEqual(
                    validate_profile_outputs({"out": str(store_out)}, present=True),
                    "gen-1",
                )
                (gen_dir / "usr" / ("a" * 32)).unlink()
                self.assertEqual(
                    validate_profile_outputs({"out": str(store_out)}, present=False),
                    "gen-1",
                )


if __name__ == "__main__":
    unittest.main()
