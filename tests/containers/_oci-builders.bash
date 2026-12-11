# Check script extracted from tests/containers/oci-builders.nix.
# Embedded via builtins.readFile after validation helpers and store path exports.

validate_deployment_artifact "$AMD64_DEPLOYMENT_ARTIFACT/deployment.json" "$AOS_DEPLOYMENT_CHECK" "$JQ"
for mutation in \
  '.platforms += [.platforms[0]]' \
  '.platforms[0].transaction.graph.order += [.platforms[0].transaction.graph.order[0]]' \
  '.platforms[0].packages.artifacts[0].version = "forged"'; do
  jq "$mutation" "$AMD64_DEPLOYMENT_ARTIFACT/deployment.json" > mutated-deployment.json
  if validate_deployment_artifact mutated-deployment.json "$AOS_DEPLOYMENT_CHECK" "$JQ"; then
    fail "native deployment accepted mutation: $mutation"
  fi
done
test -f "$PROFILE_BUNDLE/transaction.json"
test -f "$PROFILE_BUNDLE/packages.json"
test -f "$PROFILE_BUNDLE/evaluation.json"
jq -e '.schema == "aos.package.evaluation-input" and .scope == ["profile","system"]
  and (.libraryNarHash | test("^sha256:[0-9a-f]{64}$"))' \
  "$PROFILE_BUNDLE/evaluation.json" >/dev/null
jq -e --arg selectedOutput "$SELECTED_OUTPUT" \
  'length == 3 and ([.[] | select(.apm.explicit)] | length) == 3
  and ([.[] | select(.apm.name == "oci-profile-output-fixture")] | length) == 1
  and any(.[]; .store_path == $selectedOutput)
  and all(.[];
  .apm.registry == "image"
  and .apm.qualification == null
  and (.apm.deployment.store_path | startswith("/nix/store/"))
  and (.apm.deployment.document_sha256 | test("^sha256:[0-9a-f]{64}$")))' \
  "$PROFILE_BUNDLE/installed.json" >/dev/null
jq -c '.[] | .apm.deployment, (.apm.module_documentation // empty), (.apm.qualification // empty)' "$PROFILE_BUNDLE/installed.json" |
while IFS= read -r locator; do
  root=$(printf '%s\n' "$locator" | jq -r .store_path)
  expected=$(printf '%s\n' "$locator" | jq -r .document_sha256)
  document="$root/deployment.json"
  if [ ! -f "$document" ]; then document="$root/options.json"; fi
  if [ ! -f "$document" ]; then document="$root/qualification.json"; fi
  test "$expected" = "sha256:$(sha256sum "$document" | cut -d ' ' -f 1)"
  printf '%s\n' "$locator" > locator.json
  jq -e --slurpfile locator locator.json '
    any(.roots[]; .storePath == $locator[0].store_path
      and .narHash == $locator[0].nar_hash and .narSize == $locator[0].nar_size
      and .references == $locator[0].references)
  ' "$PROFILE_BUNDLE/admission.json" >/dev/null
done
jq -n --slurpfile packages "$PROFILE_BUNDLE/packages.json" \
  --slurpfile transaction "$PROFILE_BUNDLE/transaction.json" \
  '{packages:$packages[0],transaction:$transaction[0]}' |
  "$AOS_DEPLOYMENT_CHECK"

validate_disjoint_layer_inventories \
  policy-valid \
  "$BASE_LAYER_A" "$APPLICATION_DELTA"
if validate_disjoint_layer_inventories \
  policy-overlap \
  "$BASE_LAYER_A" "$BASE_LAYER_A" 2>/dev/null; then
  fail "realized store-path overlap was accepted"
fi
if validate_store_symlink_target \
  policy-valid.allowed \
  /nix/store/00000000000000000000000000000000-missing/bin/tool \
  1 2>/dev/null; then
  fail "facade target absent from the image closure was accepted"
fi
if validate_store_symlink_target \
  policy-valid.allowed \
  "$BASE/share/non-executable" \
  1 2>/dev/null; then
  fail "non-executable facade target was accepted"
fi
validate_store_symlink_target \
  policy-valid.allowed \
  "$BASE/bin/base-tool" \
  1
validate_store_directory_target policy-valid.allowed "$BASE"
validate_store_directory_target policy-valid.allowed "$BASE/share"
for directory_target in \
  /nix/store/00000000000000000000000000000000-missing \
  "$NATIVE_HANDLER" \
  "$BASE/share-link" \
  "$BASE/share-link/nested" \
  "$BASE/share-link/../share" \
  "$BASE/share/../share" \
  "$BASE/bin/base-tool"; do
  if validate_store_directory_target \
    policy-valid.allowed "$directory_target" 2>/dev/null; then
    fail "invalid directory target was accepted: $directory_target"
  fi
done
if validate_store_symlink_target \
  policy-valid.allowed "$BASE" 0 2>/dev/null; then
  fail "file target validation accepted a directory"
fi

assert_compact_sorted_json() {
  json_path="$1"
  jq -cS . "$json_path" > canonical.with-newline
  canonical_size=$(stat -c %s canonical.with-newline)
  truncate -s "$((canonical_size - 1))" canonical.with-newline
  cmp canonical.with-newline "$json_path" \
    || fail "$json_path is not compact sorted JSON"
}

verify_descriptor_blob() {
  descriptor="$1"
  blob="$2"
  expected_digest=$(jq -r .digest "$descriptor")
  expected_size=$(jq -r .size "$descriptor")
  actual_digest="sha256:$(sha256sum "$blob" | cut -d ' ' -f 1)"
  actual_size=$(stat -c %s "$blob")
  test "$expected_digest" = "$actual_digest" \
    || fail "descriptor digest mismatch for $blob"
  test "$expected_size" -eq "$actual_size" \
    || fail "descriptor size mismatch for $blob"
}

# Derivation names do not enter layer or package-document identity.
diff -r "$BASE_LAYER_A" "$BASE_LAYER_B" \
  || fail "equivalent closure layers differ by derivation name"
diff -r "$AMD64_IMAGE" "$EQUIVALENT_AMD64_IMAGE" \
  || fail "equivalent images differ by derivation name"
assert_compact_sorted_json "$BASE_LAYER_A/descriptor.json"
assert_compact_sorted_json "$BASE_LAYER_A/closure.json"
verify_descriptor_blob "$BASE_LAYER_A/descriptor.json" "$BASE_LAYER_A/blob"

jq -e --arg base "$BASE" '
  (.paths | length) == 1 and .paths[0].path == $base
' "$BASE_LAYER_A/closure.json" >/dev/null \
  || fail "base closure inventory is incorrect"
jq -e --arg app "$APPLICATION" --arg base "$BASE" '
  (.paths | length) == 1
  and .paths[0].path == $app
  and ([.paths[].path] | index($base) | not)
' "$APPLICATION_DELTA/closure.json" >/dev/null \
  || fail "closure subtraction did not produce the exact delta"

original_base_digest=$(jq -r '.layers[0].digest' "$AMD64_IMAGE/manifest.json")
changed_base_digest=$(jq -r '.layers[0].digest' "$CHANGED_AMD64_IMAGE/manifest.json")
original_app_digest=$(jq -r '.layers[1].digest' "$AMD64_IMAGE/manifest.json")
changed_app_digest=$(jq -r '.layers[1].digest' "$CHANGED_AMD64_IMAGE/manifest.json")
test "$original_base_digest" = "$changed_base_digest" \
  || fail "changed application invalidated the canonical base layer"
test "$original_app_digest" != "$changed_app_digest" \
  || fail "changed application did not produce a changed delta layer"

mkdir metadata-root
gzip -dc "$METADATA/blob" | tar --same-permissions --no-same-owner -xf - -C metadata-root
test "$(stat -c %a metadata-root/tmp)" = 1777 \
  || fail "metadata layer lost sticky /tmp mode"
test "$(readlink metadata-root/bin/base-tool)" = "$BASE/bin/base-tool" \
  || fail "metadata layer changed an authored symlink"
test "$(readlink metadata-root/usr/lib/base-runtime)" = "$BASE" \
  || fail "metadata layer changed its admitted directory target"
test -f metadata-root/etc/os-release
grep -Fx 'generated registration bytes' metadata-root/usr/lib/aos/nix-registration >/dev/null \
  || fail "store-backed metadata source bytes changed"
test ! -e metadata-root/etc/hosts
test ! -e metadata-root/etc/resolv.conf

for image in "$AMD64_IMAGE" "$ARM64_IMAGE"; do
  test -f "$image/layout/oci-layout"
  test -f "$image/layout/index.json"
  test -f "$image/image.oci.tar"
  test -z "$(find "$image/layout" -type l -print -quit)" \
    || fail "OCI layout contains a symlink"
  assert_compact_sorted_json "$image/config.json"
  assert_compact_sorted_json "$image/manifest.json"
  assert_compact_sorted_json "$image/layout/index.json"
  jq -e '
    .rootfs.type == "layers"
    and (.rootfs.diff_ids | length) == 4
    and .config.Entrypoint == ["/bin/base-tool"]
    and .config.ExposedPorts == {"8080/tcp": {}}
  ' "$image/config.json" >/dev/null \
    || fail "image config contract is incorrect"
  jq -e '(.layers | length) == 4' "$image/manifest.json" >/dev/null \
    || fail "platform manifest layer count is incorrect"

  for blob in "$image/layout/blobs/sha256/"*; do
    test "$(sha256sum "$blob" | cut -d ' ' -f 1)" = "${blob##*/}" \
      || fail "layout blob filename does not equal its digest"
  done

  mkdir extracted-layout
  tar -xf "$image/image.oci.tar" -C extracted-layout
  diff -r "$image/layout" extracted-layout \
    || fail "OCI archive does not reproduce its layout"
  rm -rf extracted-layout
done

manifest_hex=$(jq -r '.digest | sub("^sha256:"; "")' "$AMD64_IMAGE/manifest-descriptor.json")
cp "$AMD64_IMAGE/manifest.json" mismatched-manifest-sidecar.json
jq -cS '.annotations."dev.andyl.aos.deployment.digest" = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"' \
  mismatched-manifest-sidecar.json > mismatched-manifest-sidecar.next.json
mv mismatched-manifest-sidecar.next.json mismatched-manifest-sidecar.json
if cmp mismatched-manifest-sidecar.json "$AMD64_IMAGE/layout/blobs/sha256/$manifest_hex"; then
  fail "mismatched platform manifest sidecar/blob fixture was accepted"
fi

single_index_digest=$(jq -r .digest "$SINGLE_PLATFORM/index-descriptor.json")
single_index_hex=${single_index_digest#sha256:}
verify_descriptor_blob \
  "$SINGLE_PLATFORM/index-descriptor.json" \
  "$SINGLE_PLATFORM/layout/blobs/sha256/$single_index_hex"
test "$(find "$SINGLE_PLATFORM/layout/blobs/sha256" -name "$single_index_hex" | wc -l)" -eq 1 \
  || fail "single-platform index did not retain its exact index digest"

# Source entry indexes are evidence of the input images, not members
# of the composed descriptor closure. Unknown extra blobs still fail.
for composed in "$MULTI_PLATFORM" "$SINGLE_PLATFORM"; do
  jq -r '.manifests[].digest | sub("^sha256:"; "")' \
    "$composed/layout/index.json" > expected-blobs
  jq -r '.manifests[].digest | sub("^sha256:"; "")' \
    "$composed/image-index.json" > platform-manifests
  while IFS= read -r manifest_hex; do
    printf '%s\n' "$manifest_hex" >> expected-blobs
    jq -r '(.config, .layers[]) | .digest | sub("^sha256:"; "")' \
      "$composed/layout/blobs/sha256/$manifest_hex" >> expected-blobs
  done < platform-manifests
  sort -u expected-blobs > expected-blobs.sorted
  find "$composed/layout/blobs/sha256" -type f -printf '%f\n' | sort > actual-blobs.sorted
  cmp expected-blobs.sorted actual-blobs.sorted \
    || fail "composed layout includes content outside its descriptor closure"
done
assert_compact_sorted_json "$MULTI_PLATFORM/image-index.json"
assert_compact_sorted_json "$MULTI_PLATFORM/layout/index.json"
deployment_hex=$(sha256sum "$MULTI_PLATFORM/deployment.json" | cut -d ' ' -f 1)
jq -e --arg handler "$NATIVE_HANDLER" '
  .schema == "aos.artifact.deployment/v1"
  and (.platforms | length) == 2
  and all(.platforms[];
    .transaction.artifacts == .packages.artifacts
    and (.transaction.graph.nodes | length) == 1
    and any(.transaction.artifacts[]; .path == $handler)
  )
' "$MULTI_PLATFORM/deployment.json" >/dev/null || fail "native graph identities were lost"
jq -e --arg abilityDigest "sha256:$deployment_hex" '
  (.manifests | length) == 2
  and .manifests[0].platform.architecture == "amd64"
  and .manifests[1].platform.architecture == "arm64"
  and .annotations."dev.andyl.aos.deployment.digest" == $abilityDigest
' "$MULTI_PLATFORM/image-index.json" >/dev/null \
  || fail "multi-platform descriptors are missing or not canonical"
jq -e '
  (.manifests | length) == 1
  and .manifests[0].mediaType == "application/vnd.oci.image.index.v1+json"
' "$MULTI_PLATFORM/layout/index.json" >/dev/null \
  || fail "layout root does not point at the multi-platform index"
jq -e \
  --slurpfile descriptor "$MULTI_PLATFORM/index-descriptor.json" \
  --slurpfile index "$MULTI_PLATFORM/image-index.json" '
    .manifests == [$descriptor[0]]
    and $descriptor[0].annotations == $index[0].annotations
    and $descriptor[0].annotations."org.opencontainers.image.ref.name"
      == "aos-fixture:latest"
  ' "$MULTI_PLATFORM/layout/index.json" >/dev/null \
  || fail "layout root descriptor annotations diverge from the image index"
index_digest=$(jq -r .digest "$MULTI_PLATFORM/index-descriptor.json")
index_hex=${index_digest#sha256:}
verify_descriptor_blob \
  "$MULTI_PLATFORM/index-descriptor.json" \
  "$MULTI_PLATFORM/layout/blobs/sha256/$index_hex"

single_index_digest=$(jq -r .digest "$SINGLE_PLATFORM/index-descriptor.json")
single_index_hex=${single_index_digest#sha256:}
verify_descriptor_blob \
  "$SINGLE_PLATFORM/index-descriptor.json" \
  "$SINGLE_PLATFORM/layout/blobs/sha256/$single_index_hex"
test "$(find "$SINGLE_PLATFORM/layout/blobs/sha256" -name "$single_index_hex" | wc -l)" -eq 1 \
  || fail "single-platform index did not reuse its identical input blob"

base_digest=$(jq -r .digest "$BASE_LAYER_A/descriptor.json")
base_hex=${base_digest#sha256:}
test -f "$MULTI_PLATFORM/layout/blobs/sha256/$base_hex" \
  || fail "shared base layer is absent from the composed layout"
test "$(find "$MULTI_PLATFORM/layout/blobs/sha256" -name "$base_hex" | wc -l)" -eq 1 \
  || fail "shared base layer was copied more than once"

mkdir docker-root
tar -xf "$DOCKER_ARCHIVE/image.docker.tar" -C docker-root
assert_compact_sorted_json docker-root/manifest.json
jq -e '
  length == 1
  and .[0].RepoTags == ["aos-fixture:latest"]
  and (.[0].Layers | length) == 4
' docker-root/manifest.json >/dev/null \
  || fail "Docker archive manifest is incorrect"
jq -r '.[0].Layers[]' docker-root/manifest.json | while IFS= read -r layer; do
  test -f "docker-root/$layer" \
    || fail "Docker archive layer is missing: $layer"
done
test -f "$AMD64_IMAGE/runtime-closure-audit.json" \
  || fail "image did not retain its required runtime audit report"

mkdir -p "$out"
cp "$MULTI_PLATFORM/index-descriptor.json" "$out/index-descriptor.json"
printf '%s\n' ok > "$out/result"
