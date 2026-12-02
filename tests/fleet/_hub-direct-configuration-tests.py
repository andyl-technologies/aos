"""Worker staging contracts bind reviewed flags to the exact provider report."""

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location("direct_configuration", Path(__file__).with_name(
    "_hub-direct-configuration.py"))
configuration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(configuration)


def observation(phase, result, status, **fields):
    observed = {"operation_id": phase, "phase": phase, "result": result, "status": status,
        "response_bytes": 0, "response_sha256": hashlib.sha256(b"").hexdigest(),
        "provider_request_id": None, "error_code": None, "etag": None,
        "provider_version": None, "actual_size": None, "actual_sha256": None}
    observed.update(fields)
    return observed


def enforced_report():
    """A provider report whose trailing conditional PUT experiment held."""
    first = {"etag": "\"first\"", "actual_size": 32, "actual_sha256": "1" * 64}
    second = {"etag": "\"second\"", "actual_size": 33, "actual_sha256": "2" * 64}
    precondition = {"error_code": "PreconditionFailed", "response_bytes": 120,
        "response_sha256": "3" * 64}
    return {
        "cleanup_state": "retained_known_objects",
        "conditional_put_state": "enforced",
        "observations": [
            observation("late_part_after_abort", "denied", 404, error_code="NoSuchUpload"),
            observation("conditional_create", "positive", 200, **first),
            observation("conditional_create_conflict", "denied", 412, **precondition),
            observation("conditional_create_head", "positive", 200, **first),
            observation("conditional_replace", "positive", 200, **second),
            observation("conditional_replace_stale", "denied", 412),
            observation("conditional_replace_head", "positive", 200, **second),
            observation("reject_wrong_put_checksum", "denied", 400, error_code="InvalidDigest"),
            observation("wrong_put_checksum_absent", "denied", 404),
        ],
    }


def encoded(report):
    return json.dumps(report, sort_keys=True, separators=(",", ":")).encode()


def inputs(report_bytes, conditional_put_enforced=True):
    staging_prefix = "binding/.aos-direct-qualification/run/.aos-direct-upload"
    bootstrap = {
        "version": 1,
        "publication": {"authority": {"guard_namespace_id": "namespace"}, "aliases": []},
        "issuer_installation": {"executor_identity": "executor"},
        "selector": {"writeCredential": {"id": "write"}, "readCredential": {"id": "read"},
            "presignCredential": {"id": "presign"}},
        "staging_prefix": staging_prefix,
        "issuer_key_id": "issuer", "issuer_public_key": "a" * 64,
        "timing_profile": {"name": "fixture"}, "clock_uncertainty": 5,
        "write_cohort": {"purpose": "write"}, "read_cohort": {"purpose": "read"},
    }
    contract = {
        "contract_id": "emulated-controlled-provider",
        "evidence_digest": hashlib.sha256(report_bytes).hexdigest(),
        "private_completed_stage": True, "completed_upload_id_rejects_late_parts": True,
        "multipart_abort_closes_upload_id": True, "multipart_copy_from_immutable_source": True,
        "upload_part_checksum_enforced": True,
        "conditional_put_enforced": conditional_put_enforced,
    }
    policy = {"policyId": "policy", "policyDigest": "b" * 64, "namespace": "namespace"}
    return bootstrap, contract, report_bytes, policy, "md5", 900


class ConditionalPutContractTests(unittest.TestCase):
    def test_enforced_report_projects_the_flag_into_the_staging_domain(self):
        report_bytes = encoded(enforced_report())
        self.assertTrue(configuration.conditional_put_observed(report_bytes))

        result = configuration.external_consumer_configuration(*inputs(report_bytes))

        domain = result["HUB_EXTERNAL_STAGING_CONSUMER"]["domains"][0]
        self.assertIs(domain["provider_contract"]["conditional_put_enforced"], True)
        self.assertEqual(set(domain["provider_contract"]), configuration.PROVIDER_CONTRACT_FIELDS)

    def test_unenforced_report_admits_only_the_staged_fallback(self):
        report = enforced_report()
        report["conditional_put_state"] = "unenforced"
        # The provider overwrote the object instead of refusing If-None-Match.
        report["observations"][2] = observation("conditional_create_conflict", "positive", 200,
            etag="\"overwritten\"", actual_size=33, actual_sha256="2" * 64)
        del report["observations"][3:]
        report_bytes = encoded(report)
        self.assertFalse(configuration.conditional_put_observed(report_bytes))

        with self.assertRaisesRegex(ValueError, "conditional PUT enforcement"):
            configuration.external_consumer_configuration(*inputs(report_bytes))
        result = configuration.external_consumer_configuration(*inputs(report_bytes, False))
        domain = result["HUB_EXTERNAL_STAGING_CONSUMER"]["domains"][0]
        self.assertIs(domain["provider_contract"]["conditional_put_enforced"], False)

    def test_altered_or_incomplete_evidence_fails_closed(self):
        def change(mutate):
            report = enforced_report()
            mutate(report)
            return encoded(report)

        cases = {
            "stated only": lambda r: r["observations"].pop(),
            "missing experiment": lambda r: r["observations"].__delitem__(slice(1, None)),
            "reordered": lambda r: r["observations"].insert(1, r["observations"].pop(2)),
            "head checksum": lambda r: r["observations"][6].update(actual_sha256="9" * 64),
            "head etag": lambda r: r["observations"][3].update(etag="\"other\""),
            "same replacement": lambda r: r["observations"][4].update(etag="\"first\""),
            "unqualified precondition": lambda r: r["observations"][2].update(error_code="AccessDenied"),
            "checksum accepted": lambda r: r["observations"][7].update(result="positive", status=200),
            "checksum code": lambda r: r["observations"][7].update(error_code="AccessDenied"),
            "absent object": lambda r: r["observations"][8].update(status=200, result="positive"),
            "duplicate step": lambda r: r["observations"].insert(0, copy.deepcopy(r["observations"][1])),
            "state": lambda r: r.update(conditional_put_state="unenforced"),
        }
        for label, mutate in cases.items():
            with self.subTest(label):
                report_bytes = change(mutate)
                self.assertFalse(configuration.conditional_put_observed(report_bytes))
                with self.assertRaisesRegex(ValueError, "conditional PUT enforcement"):
                    configuration.external_consumer_configuration(*inputs(report_bytes))
        self.assertFalse(configuration.conditional_put_observed(b"not json"))
        self.assertFalse(configuration.conditional_put_observed(b"[]"))

    def test_contract_schema_remains_closed_and_typed(self):
        report_bytes = encoded(enforced_report())
        bootstrap, contract, *rest = inputs(report_bytes)
        for mutate in (lambda c: c.pop("conditional_put_enforced"),
                       lambda c: c.update(conditional_put_enforced="true"),
                       lambda c: c.update(maximum_inline_bytes=1)):
            changed = copy.deepcopy(contract)
            mutate(changed)
            with self.assertRaises(ValueError):
                configuration.external_consumer_configuration(bootstrap, changed, *rest)

        # The contract is bound to these exact report bytes.
        with self.assertRaisesRegex(ValueError, "selected provider observations"):
            configuration.external_consumer_configuration(bootstrap, contract,
                report_bytes + b"\n", *rest[1:])


if __name__ == "__main__":
    unittest.main()
