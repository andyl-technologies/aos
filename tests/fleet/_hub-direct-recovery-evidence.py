"""Assess recovery coverage without reconstructing killed client counters.

A terminal invocation describes only its fresh attempts. Complete recovered
publication coverage comes from exact retained originals, provider byte receipts
and final verified inventory; these never become synthetic client counters.
"""


def assert_direct_recovered_activity(known, corpus, recovery, mapping, provider, native_requests):
    """Require complete real provider coverage and explicitly partial client data."""
    if (not recovery["terminalCountersUnavailable"] or recovery["interruption"] is None
            or recovery["continuity"] is None or recovery["changedSource"] is None
            or recovery["interruption"]["result"]["exitCode"] != -9
            or recovery["interruption"]["result"]["timedOut"]
            or not recovery["continuity"]["preservedPositiveParts"]
            or not recovery["changedSource"]["journalsUnchanged"]):
        raise ValueError("recovery lacks its exact interrupted original and preserved positive receipts")
    if (provider["unresolvedReceiptIndexes"] or provider["unknownCallers"]
            or provider["nativeProviderCalls"] or not mapping["originals"]):
        raise ValueError("recovered provider corpus or caller coverage remains incomplete")
    client_uploads, worker_inline_uploads = {}, {}
    for receipt in provider["classified"]:
        if not 200 <= receipt["status"] < 300 or receipt["method"] != "PUT":
            continue
        key = (receipt["sessionDigest"], receipt["originalDigest"], receipt["placementDigest"])
        if receipt["caller"] == "client" and receipt["location"] == "stage":
            client_uploads[key] = client_uploads.get(key, 0) + receipt["objectTransferBytes"]
        elif receipt["caller"] == "worker" and receipt["location"] == "final":
            worker_inline_uploads[key] = worker_inline_uploads.get(key, 0) + receipt["objectTransferBytes"]
    coverage = []
    has_inline = False
    staged_metadata_count, staged_metadata_bytes = 0, 0
    for original in mapping["originals"]:
        key = (original["sessionDigest"], original["originalDigest"], original["placementDigest"])
        delivery_path = original.get("deliveryPath", "staged")
        if delivery_path == "inline":
            has_inline = True
            client_received = 0
            worker_received = worker_inline_uploads.get(key, 0)
            if worker_received < int(original["byteSize"]):
                raise ValueError("one verified recovered inline original lacks actual positive worker provider byte coverage")
        else:
            client_received = client_uploads.get(key, 0)
            worker_received = 0
            if client_received < int(original["byteSize"]):
                raise ValueError("one verified recovered original lacks actual positive client provider byte coverage")
            if original.get("dependencyPhase") == "visibility":
                staged_metadata_count += 1
                staged_metadata_bytes += int(original["byteSize"])
        coverage.append({"sessionDigest": key[0], "originalDigest": key[1],
            "placementDigest": key[2], "deliveryPath": delivery_path,
            "verifiedOriginalBytes": int(original["byteSize"]),
            "positiveClientProviderBodyBytes": client_received,
            "positiveWorkerInlineProviderBodyBytes": worker_received})
    # A is interrupted during Content. Its later Visibility transfer and B's
    # distinct large original still have actual terminal counters. Earlier A
    # transfers remain unavailable here even if their provider receipts exist.
    # Inline Visibility pointers travel via PublishInlineBatch rather than
    # client staged S3 uploads, so client provider_successes only count staged
    # objects while full provider coverage above checks every original.
    if has_inline:
        minimum_known_bytes = DIRECT_LARGE_OBJECT_BYTES + staged_metadata_bytes
        minimum_provider_successes = staged_metadata_count + 1
    else:
        minimum_known_bytes = DIRECT_LARGE_OBJECT_BYTES + corpus["metadata_source_bytes"]
        minimum_provider_successes = DIRECT_METADATA_OBJECT_COUNT + 1
    if (known["acknowledged_bytes"] < minimum_known_bytes
            or known["provider_successes"] < minimum_provider_successes
            or known["max_provider_active"] < 2
            or known["caps"] < 1 or known["identity"] < 1 or known["commit"] < 1):
        raise ValueError("completed recovery invocations lack actual remaining client activity")
    if has_inline:
        inline_auth = sum(
            request["procedure"] == "/aos.hub.v1.DirectUploadService/PublishInlineBatch"
            and request.get("phase") == "inline-authorize"
            and request["method"] == "POST" and request["status"] == 200
            for request in native_requests
        )
        inline_commit = sum(
            request["procedure"] == "/aos.hub.v1.DirectUploadService/PublishInlineBatch"
            and request.get("phase") == "inline-commit"
            and request["method"] == "POST" and request["status"] == 200
            for request in native_requests
        )
        if inline_auth < 1 or inline_commit < 1:
            raise ValueError("actual Native boundary lacks successful inline Visibility control coverage")
    for phase in ("begin", "grant", "report", "complete"):
        if not 0 < known[phase] < DIRECT_METADATA_OBJECT_COUNT + DIRECT_LARGE_OBJECT_COUNT:
            raise ValueError("completed recovery controls lack actual bounded batching")
    manifest_routes = {
        "begin": "BeginRegistryPublicationManifest", "append": "AppendRegistryPublicationManifest",
        "seal": "SealRegistryPublicationManifest", "commit": "CommitRegistryPublication",
    }
    manifest_calls = {name: sum(request["procedure"] == "/aos.hub.v1.PublishService/" + method
        and request["method"] == "POST" and request["status"] == 200
        for request in native_requests) for name, method in manifest_routes.items()}
    if (manifest_calls["begin"] < 1 or manifest_calls["append"] < 2
            or manifest_calls["seal"] < 1 or manifest_calls["commit"] < 1):
        raise ValueError("actual Native boundary lacks successful original manifest control coverage")
    result = {"version": 1, "clientTerminalCountersComplete": False,
        "unavailableInvocations": recovery["terminalCountersUnavailable"],
        "knownTerminalAcknowledgedBytes": known["acknowledged_bytes"],
        "positiveClientProviderBodyBytes": sum(row["positiveClientProviderBodyBytes"] for row in coverage),
        "positiveWorkerInlineProviderBodyBytes": sum(row["positiveWorkerInlineProviderBodyBytes"] for row in coverage),
        "providerCoverage": coverage, "nativeManifestCalls": manifest_calls,
        "scope": "actual interruption-inclusive traffic and preserved final originals; provider bytes include retries, no unique-range or reconstructed client-counter inference"}
    retain_direct_flow("actual-recovered-publication-activity.json", result)
    return result
