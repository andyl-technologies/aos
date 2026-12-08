"""Project actual SQL bootstrap and reviewed provider inputs into Worker bindings.

This module copies authority, credential and issuer identities from the genuine
operator export. Provider closure and private policy are separately supplied
observations. Producing configuration grants no runtime acceptance.
"""

import copy
import hashlib
import ipaddress
import json
import re


PROVIDER_CONTRACT_FIELDS = {
    "contract_id", "evidence_digest", "private_completed_stage",
    "completed_upload_id_rejects_late_parts", "multipart_abort_closes_upload_id",
    "multipart_copy_from_immutable_source", "upload_part_checksum_enforced",
    "conditional_put_enforced",
}

# The provider conformance report ends with this conditional whole-object PUT
# experiment. Each step is (phase, result, HTTP status) when it held; the run
# stops at the first deviation and states "unenforced" instead.
CONDITIONAL_PUT_STEPS = (
    ("conditional_create", "positive", 200),
    ("conditional_create_conflict", "denied", 412),
    ("conditional_create_head", "positive", 200),
    ("conditional_replace", "positive", 200),
    ("conditional_replace_stale", "denied", 412),
    ("conditional_replace_head", "positive", 200),
    ("reject_wrong_put_checksum", "denied", 400),
    ("wrong_put_checksum_absent", "denied", 404),
)
CHECKSUM_REFUSAL_CODES = {"BadDigest", "InvalidDigest", "ChecksumMismatch"}


def issuer_service_binding(native_address, port, trusted_certificate, certificate_host):
    """Route to the Native VM's metadata issuer with its actual TLS verifier."""
    address = ipaddress.IPv4Address(native_address)
    if not address.is_private or address.is_loopback:
        raise ValueError("issuer requires the observed private Native VM address")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("issuer listener port is invalid")
    if not trusted_certificate.startswith("-----BEGIN CERTIFICATE-----"):
        raise ValueError("issuer requires an explicit observed certificate authority")
    if not isinstance(certificate_host, str) or not certificate_host:
        raise ValueError("issuer requires the hostname checked against its installed leaf")
    return {
        "external": {
            "address": f"{address}:{port}",
            # The pinned Miniflare union tries optional HTTP first. An explicit
            # null rejects that branch and preserves verified HTTPS settings.
            "http": None,
            "https": {
                "certificateHost": certificate_host,
                "tlsOptions": {
                    "trustBrowserCas": False,
                    "trustedCertificates": [trusted_certificate],
                },
            },
        },
    }


def conditional_put_observed(provider_report_bytes):
    """Whether the selected report shows every conditional PUT step holding.

    The Worker publishes inline pointers with If-None-Match/If-Match PUTs only
    when its contract enables them; a provider ignoring the condition would
    silently replace an object. Any doubt about the report reads as not observed.
    """
    try:
        report = json.loads(provider_report_bytes)
    except (TypeError, ValueError):
        return False
    if not isinstance(report, dict) or report.get("conditional_put_state") != "enforced":
        return False
    observations = report.get("observations")
    count = len(CONDITIONAL_PUT_STEPS)
    if (not isinstance(observations, list) or len(observations) < count
            or not all(isinstance(observed, dict) for observed in observations)):
        return False

    # The experiment is the report's complete trailing sequence.
    phases = {phase for phase, _, _ in CONDITIONAL_PUT_STEPS}
    steps = observations[-count:]
    if any(observed.get("phase") in phases for observed in observations[:-count]):
        return False
    if [(observed.get("phase"), observed.get("result"), observed.get("status"))
            for observed in steps] != list(CONDITIONAL_PUT_STEPS):
        return False

    create, conflict, create_head, replace, stale, replace_head, refused, absent = steps
    writes_identified = all(
        isinstance(write.get("etag"), str) and write["etag"]
        and isinstance(write.get("actual_sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", write["actual_sha256"]) is not None
        and type(write.get("actual_size")) is int
        for write in (create, replace))
    heads_report_writes = all(
        (head.get("etag"), head.get("actual_size"), head.get("actual_sha256"))
        == (write.get("etag"), write.get("actual_size"), write.get("actual_sha256"))
        for head, write in ((create_head, create), (replace_head, replace)))
    preconditions_refused = all(
        observed.get("error_code") == "PreconditionFailed"
        or (observed.get("error_code") is None and observed.get("response_bytes") == 0)
        for observed in (conflict, stale))
    return (
        writes_identified and heads_report_writes and preconditions_refused
        and replace["etag"] != create["etag"]
        and replace["actual_sha256"] != create["actual_sha256"]
        and refused.get("error_code") in CHECKSUM_REFUSAL_CODES
        and absent.get("actual_sha256") is None
    )


def external_consumer_configuration(bootstrap, provider_contract, provider_report_bytes,
                                    private_stage_policy, checksum_algorithm,
                                    maximum_grant_lifetime):
    """Bind a bootstrap projection to the exact selected provider report bytes."""
    if bootstrap["version"] != 1:
        raise ValueError("unsupported authority bootstrap version")
    if set(provider_contract) != PROVIDER_CONTRACT_FIELDS:
        raise ValueError("provider contract differs from the closed Worker schema")
    if not provider_contract["contract_id"].startswith("emulated-"):
        raise ValueError("the fleet requires an explicitly emulated provider contract")
    report_digest = hashlib.sha256(provider_report_bytes).hexdigest()
    if provider_contract["evidence_digest"] != report_digest:
        raise ValueError("selected provider observations differ from the contract")
    for field in PROVIDER_CONTRACT_FIELDS - {"contract_id", "evidence_digest"}:
        if type(provider_contract[field]) is not bool:
            raise ValueError("provider contract observation has an invalid type")
    # Fail closed: enabling inline conditional writes requires the bound report
    # to show the provider refusing unmet conditions and wrong checksums.
    if (provider_contract["conditional_put_enforced"]
            and not conditional_put_observed(provider_report_bytes)):
        raise ValueError("conditional PUT enforcement lacks its observed provider evidence")
    if set(private_stage_policy) != {"policyId", "policyDigest", "namespace"}:
        raise ValueError("private stage policy differs from the typed Worker schema")
    if not re.fullmatch(r"[0-9a-f]{64}", private_stage_policy["policyDigest"]):
        raise ValueError("private stage policy commitment is invalid")
    if checksum_algorithm not in {"md5", "sha256"}:
        raise ValueError("unsupported observed provider checksum contract")
    if type(maximum_grant_lifetime) is not int or not 1 <= maximum_grant_lifetime <= 3600:
        raise ValueError("delegation policy exceeds the production bound")

    publication = bootstrap["publication"]
    installation = bootstrap["issuer_installation"]
    selector = bootstrap["selector"]
    staging_prefix = bootstrap["staging_prefix"]
    components = staging_prefix.split("/")
    if (
        ".aos-direct-qualification" not in components
        or components[-1] != ".aos-direct-upload"
        or any(component in {"", ".", ".."} for component in components)
    ):
        raise ValueError("qualification staging prefix is not explicitly confined")

    object_consumer = {
        "version": 1,
        "guard_namespace_id": publication["authority"]["guard_namespace_id"],
        "executor_identity": installation["executor_identity"],
        "issuer_key_id": bootstrap["issuer_key_id"],
        "issuer_public_key": bootstrap["issuer_public_key"],
        "timing_profile": bootstrap["timing_profile"],
        "clock_uncertainty": bootstrap["clock_uncertainty"],
        "aliases": publication["aliases"],
        "cohorts": [bootstrap["write_cohort"], bootstrap["read_cohort"]],
        "publications": [publication],
    }
    stage_domain = {
        "issuer_installation": installation,
        "publication": publication,
        "write_cohort": bootstrap["write_cohort"],
        "read_cohort": bootstrap["read_cohort"],
        "write_credential": selector["writeCredential"],
        "read_credential": selector["readCredential"],
        "presign_credential": selector["presignCredential"],
        "private_stage_policy": private_stage_policy,
        "staging_prefix": staging_prefix,
        "checksum_algorithm": checksum_algorithm,
        "maximum_grant_lifetime": str(maximum_grant_lifetime),
        "provider_contract": provider_contract,
    }
    # Preserve the exported typed values without giving later caller mutations
    # a way to change the selected original configuration.
    return copy.deepcopy({
        "HUB_EXTERNAL_OBJECT_CONSUMER": object_consumer,
        "HUB_EXTERNAL_STAGING_CONSUMER": {"version": 1, "domains": [stage_domain]},
    })
