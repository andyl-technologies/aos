# shellcheck shell=bash
# Qualification script for tests/containers/production-multi-platform.nix.
# Store paths, platform metadata JSON, and `validate_deployment_artifact` are
# provided by the Nix preamble.

set -eu
export LC_ALL=C

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

diff -r "$PRIMARY_INDEX" "$REPEAT_INDEX" \
  || fail "equivalent multi-platform OCI indexes differ"
cmp "$PRIMARY_INDEX/image.oci.tar" "$REPEAT_INDEX/image.oci.tar" \
  || fail "equivalent multi-platform OCI archives differ"
diff -r "$EVIDENCE" "$EVIDENCE_REPEAT" \
  || fail "equivalent multi-platform evidence differs"
cmp "$EVIDENCE/evidence.oci.tar" "$EVIDENCE_REPEAT/evidence.oci.tar" \
  || fail "equivalent multi-platform evidence archives differ"
diff -r "$PUBLICATION_INPUTS" "$PUBLICATION_INPUTS_REPEAT" \
  || fail "equivalent external-signing input bundles differ"

jq -e --argjson architectures "$ARCHITECTURES_JSON" '
  .schemaVersion == 2
  and .mediaType == "application/vnd.oci.image.index.v1+json"
  and [.manifests[].platform] == ($architectures | map({architecture: ., os: "linux"}))
  and ([.manifests[].digest] | length) == ([.manifests[].digest] | unique | length)
' "$PRIMARY_INDEX/image-index.json" >/dev/null \
  || fail "production index is not the exact canonical $ARCHITECTURES_LABEL set"

validate_deployment_artifact "$PRIMARY_INDEX/deployment.json" \
  "$DEPLOYMENT_CHECK_BIN" "$JQ_BIN"
deployment_digest=$(sha256sum "$PRIMARY_INDEX/deployment.json" | cut -d ' ' -f 1)
jq -e --argjson architectures "$ARCHITECTURES_JSON" '
  .schema == "aos.artifact.deployment/v1"
  and .artifactClass == "container"
  and .executionStage == null
  and [.platforms[].platform] == ($architectures | map({os: "linux", architecture: .}))
' "$PRIMARY_INDEX/deployment.json" >/dev/null \
  || fail "production deployment is not the exact released platform transaction set"
jq -e \
  --arg digest "sha256:$deployment_digest" '
    .annotations."dev.andyl.aos.deployment.digest" == $digest
  ' "$PRIMARY_INDEX/image-index.json" >/dev/null \
  || fail "production index does not bind its native deployment"

jq -e \
  --arg referenceName "$REFERENCE_NAME" \
  --slurpfile descriptor "$PRIMARY_INDEX/index-descriptor.json" \
  --slurpfile index "$PRIMARY_INDEX/image-index.json" '
    .manifests == [$descriptor[0]]
    and $descriptor[0].annotations == $index[0].annotations
    and $descriptor[0].annotations."org.opencontainers.image.ref.name" == $referenceName
  ' "$PRIMARY_INDEX/layout/index.json" >/dev/null \
  || fail "production root descriptor annotations diverge from the signed index"

jq -e \
  --argjson architectures "$ARCHITECTURES_JSON" \
  --slurpfile descriptor "$PRIMARY_INDEX/index-descriptor.json" \
  --slurpfile index "$PRIMARY_INDEX/image-index.json" '
    .schema == "aos.container.signature-input/v2"
    and .oci.index == $descriptor[0]
    and .oci.platformManifests == $index[0].manifests
    and (.oci.platformManifests | length) == ($architectures | length)
    and .evidence.deployment.artifactType
      == "application/vnd.aos.artifact.deployment.v1+json"
    and (has("qualification") | not)
  ' "$EVIDENCE/signature-input.json" >/dev/null \
  || fail "signature input does not bind the coordinated production index"

jq -e \
  --slurpfile input "$EVIDENCE/signature-input.json" '
    .schema == "aos.container.signing-request/v2"
    and .unsignedRelease.oci == $input[0].oci
    and .requiredOutput.finalSidecarPath == "containers/v1/index.json"
    and .requiredOutput.finalSidecarMediaType
      == "application/vnd.aos.container-release.v1+json"
    and .constraints.privateMaterialPermittedInNixBuild == false
    and .constraints.exactInputBytesRequired == true
  ' "$EVIDENCE/signing-request.json" >/dev/null \
  || fail "external signing request is not bound to the exact unsigned input"

test ! -e "$PUBLICATION_INPUTS/container-release.json" \
  || fail "pure Nix output fabricated a signed container release"
test -f "$PUBLICATION_INPUTS/EXTERNAL-SIGNING-REQUIRED"
cmp "$PUBLICATION_INPUTS/signature-input.json" "$EVIDENCE/signature-input.json"
cmp "$PUBLICATION_INPUTS/signing-request.json" "$EVIDENCE/signing-request.json"
diff -r "$PUBLICATION_INPUTS/oci-layout" "$PRIMARY_INDEX/layout"
diff -r "$PUBLICATION_INPUTS/evidence-layout" "$EVIDENCE/layout"

mkdir extracted-layout
tar -xf "$PUBLICATION_INPUTS/image.oci.tar" -C extracted-layout
diff -r extracted-layout "$PUBLICATION_INPUTS/oci-layout" \
  || fail "production OCI archive does not reproduce its layout"

index_digest=$(jq -r .digest "$PRIMARY_INDEX/index-descriptor.json")
index_hex=${index_digest#sha256:}
test -f "$PRIMARY_INDEX/layout/blobs/sha256/$index_hex" \
  || fail "coordinated index descriptor blob is absent"
test "$(sha256sum "$PRIMARY_INDEX/layout/blobs/sha256/$index_hex" | cut -d ' ' -f 1)" = "$index_hex" \
  || fail "coordinated index descriptor blob is corrupt"

mkdir -p "$out"
jq -S -n \
  --arg schema 'aos.container.multi-platform-qualification/v1' \
  --arg indexDigest "$index_digest" \
  --arg indexArchiveSha256 "$(sha256sum "$PRIMARY_INDEX/image.oci.tar" | cut -d ' ' -f 1)" \
  --arg evidenceArchiveSha256 "$(sha256sum "$EVIDENCE/evidence.oci.tar" | cut -d ' ' -f 1)" \
  --arg signatureInputSha256 "$(sha256sum "$EVIDENCE/signature-input.json" | cut -d ' ' -f 1)" \
  --arg schedulerSystem "$SCHEDULER_SYSTEM" \
  --argjson systems "$SYSTEMS_JSON" \
  --argjson architectures "$ARCHITECTURES_JSON" \
  --argjson platforms "$PLATFORMS_JSON" '
    {
      schema: $schema,
      systems: $systems,
      platforms: ($architectures | map({os: "linux", architecture: .})),
      builderRequirement: {
        schedulerSystem: $schedulerSystem,
        targetSystems: $systems,
        targetExecution: ($platforms | map({key: .system, value: .execution}) | from_entries),
        requiresConfiguredBinfmt: ($platforms | map(select(.execution == "qemu-binfmt") | .system)),
        nativeTargetBuilderRequired: false
      },
      comparisons: {
        platformArtifacts: true,
        index: true,
        evidence: true,
        publicationInputs: true
      },
      indexDigest: $indexDigest,
      sha256: {
        indexArchive: $indexArchiveSha256,
        evidenceArchive: $evidenceArchiveSha256,
        signatureInput: $signatureInputSha256
      }
    }
  ' > "$out/evidence.json"
printf '%s\n' PASS > "$out/result"
