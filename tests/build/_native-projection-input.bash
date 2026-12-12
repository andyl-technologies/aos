# shellcheck shell=bash
# Build-time assertions for tests/build/native-projection-input.nix.
# Store paths and catalog fixtures are bound by the Nix preamble.

"$JQ_BIN" -en --slurpfile full "$FULL" --slurpfile projection "$PROJECTION" \
  '$full == $projection and ($projection[0].moduleEnvelopes | keys) == ["native-projection-payload", "native-projection-schema"]' >/dev/null

"$JQ_BIN" -e --arg payload "$PACKAGE_OUT" \
  --arg unused "$PACKAGE_UNUSED" \
  'any(.paths[]; .path == $payload) and (all(.paths[]; .path != $unused))' \
  "$FULL_INVENTORY/inventory.json" >/dev/null

"$JQ_BIN" -e --arg payload "$PACKAGE_OUT" \
  --arg unused "$PACKAGE_UNUSED" \
  --arg source "$PACKAGE_MODULE" \
  --arg schemaPayload "$SCHEMA_OUT" \
  --arg schemaSource "$SCHEMA_MODULE" \
  --arg envelope "$PACKAGE_ENVELOPE" \
  --arg schemaEnvelope "$SCHEMA_ENVELOPE" \
  --arg custody "$CUSTODY_SOURCE" \
  'all(.paths[]; .path != $payload and .path != $unused and .path != $schemaPayload)
    and any(.paths[]; .path == $source)
    and any(.paths[]; .path == $schemaSource)
    and any(.paths[]; .path == $envelope)
    and any(.paths[]; .path == $schemaEnvelope)
    and any(.paths[]; .path == $custody)' \
  "$PROJECTION_INVENTORY/inventory.json" >/dev/null

# Admitted source-only packages preserve their authenticated catalogs
# without becoming installed payloads, even in a profile bundle.
"$JQ_BIN" -e '
  .packages.artifacts == [] and .packageEnvelopes == {}
    and (.packages.modules | map(.name)) == ["native-projection-payload", "native-projection-schema"]
    and (.moduleEnvelopes | keys) == ["native-projection-payload", "native-projection-schema"]' \
  "$SOURCE_ONLY_DESCRIPTOR" >/dev/null
"$JQ_BIN" -e '. == []' "$SOURCE_ONLY/installed.json" >/dev/null
"$JQ_BIN" -e '.artifacts == [] and (.packages | length) == 2' \
  "$SOURCE_ONLY/transaction.json" >/dev/null

for inventory in \
  "$SOURCE_ONLY_DESCRIPTOR_INVENTORY/inventory.json" \
  "$SOURCE_ONLY_INVENTORY/inventory.json"; do
  "$JQ_BIN" -e --arg payload "$PACKAGE_OUT" \
    --arg unused "$PACKAGE_UNUSED" \
    --arg tool "$BINUTILS_OUT" \
    --arg source "$PACKAGE_MODULE" \
    --arg schemaSource "$SCHEMA_MODULE" \
    --arg envelope "$PACKAGE_ENVELOPE" \
    --arg schemaEnvelope "$SCHEMA_ENVELOPE" \
    'all(.paths[]; .path != $payload and .path != $unused and .path != $tool)
      and any(.paths[]; .path == $source)
      and any(.paths[]; .path == $schemaSource)
      and any(.paths[]; .path == $envelope)
      and any(.paths[]; .path == $schemaEnvelope)' "$inventory" >/dev/null
done

"$JQ_BIN" -e --arg payload "$PACKAGE_OUT" \
  --arg unused "$PACKAGE_UNUSED" \
  --arg tool "$BINUTILS_OUT" \
  'any(.paths[]; .path == $payload)
    and all(.paths[]; .path != $unused and .path != $tool)' \
  "$SOURCE_ONLY_CONSUMED_INVENTORY/inventory.json" >/dev/null
"$JQ_BIN" -e '. == []' "$SOURCE_ONLY_CONSUMED/installed.json" >/dev/null

# The complete catalogs remain readable while only chosen outputs
# and dependencies used by the graph enter each actual store closure.
"$JQ_BIN" -e --arg primary "$PACKAGE_OUT" \
  --arg alternate "$PACKAGE_UNUSED" \
  --arg dependency "$DEPENDENCY_OUT" \
  'any(.paths[]; .path == $primary)
    and all(.paths[]; .path != $alternate and .path != $dependency)' \
  "$PRIMARY_BUNDLE_INVENTORY/inventory.json" >/dev/null
"$JQ_BIN" -e --arg primary "$PACKAGE_OUT" \
  --arg alternate "$PACKAGE_UNUSED" \
  --arg dependency "$DEPENDENCY_OUT" \
  'any(.paths[]; .path == $alternate)
    and all(.paths[]; .path != $primary and .path != $dependency)' \
  "$ALTERNATE_BUNDLE_INVENTORY/inventory.json" >/dev/null
"$JQ_BIN" -e --arg primary "$PACKAGE_OUT" \
  --arg alternate "$PACKAGE_UNUSED" \
  --arg dependency "$DEPENDENCY_OUT" \
  'any(.paths[]; .path == $primary)
    and any(.paths[]; .path == $alternate)
    and any(.paths[]; .path == $dependency)' \
  "$CONSUMED_BUNDLE_INVENTORY/inventory.json" >/dev/null
"$JQ_BIN" -e --arg alternate "$PACKAGE_UNUSED" \
  --arg dependency "$DEPENDENCY_OUT" \
  '.artifacts[0].outputs.unused == $alternate
    and any(.packages[]; .artifacts.dependencies."native-projection-available-dependency".path == $dependency)' \
  "$PRIMARY_BUNDLE/transaction.json" >/dev/null

# Compiler-backed JSON writers used to retain this real build tool
# merely because its inert catalog path was scanner-visible.
for inventory in \
  "$FULL_INVENTORY/inventory.json" \
  "$PROJECTION_INVENTORY/inventory.json" \
  "$PRIMARY_BUNDLE_INVENTORY/inventory.json" \
  "$ALTERNATE_BUNDLE_INVENTORY/inventory.json" \
  "$CAPSULE_INVENTORY/inventory.json"; do
  "$JQ_BIN" -e --arg tool "$BINUTILS_OUT" \
    'all(.paths[]; .path != $tool)' "$inventory" >/dev/null
done

"$JQ_BIN" -e --arg tool "$BINUTILS_OUT" \
  'any(.paths[]; .path == $tool)' \
  "$CONSUMED_BUNDLE_INVENTORY/inventory.json" >/dev/null
"$JQ_BIN" -e --arg tool "$BINUTILS_OUT" \
  'any(.packages[]; .artifacts.dependencies.binutils.path == $tool)' \
  "$PRIMARY_BUNDLE/transaction.json" >/dev/null

test -L "$CAPSULE/evaluation.json"
cmp "$CAPSULE/evaluation.json" "$PROJECTION"

"$JQ_BIN" -e --arg dev "$GLIBC_DEV" \
  --arg static "$GLIBC_STATIC" \
  --arg source "$CUSTODY_SOURCE" \
  'all(.paths[]; .path != $dev and .path != $static)
    and any(.paths[]; .path == $source)' \
  "$METADATA_COMPANION_INVENTORY/inventory.json" >/dev/null
"$JQ_BIN" -e --arg dev "$GLIBC_DEV" \
  --arg static "$GLIBC_STATIC" \
  --arg source "$CUSTODY_SOURCE" \
  'all(.paths[]; .path != $dev)
    and any(.paths[]; .path == $static)
    and any(.paths[]; .path == $source)' \
  "$SELECTED_COMPANION_INVENTORY/inventory.json" >/dev/null
"$JQ_BIN" -e --arg dev "$GLIBC_DEV" \
  --arg static "$GLIBC_STATIC" \
  'all(.paths[]; .path != $dev and .path != $static)' \
  "$GLIBC_TOOLS_ENVELOPE_INVENTORY/inventory.json" >/dev/null
"$JQ_BIN" -e --arg dev "$GLIBC_DEV" \
  --arg static "$GLIBC_STATIC" \
  '.available == $dev and .selected == $static' \
  "$METADATA_COMPANION/catalog.json" >/dev/null

# The OCI metadata writer must preserve authenticated sibling output
# locators without importing the compiler's development payloads.
"$JQ_BIN" -e --arg selected "$GLIBC_OUT" \
  --arg dev "$GLIBC_DEV" \
  --arg static "$GLIBC_STATIC" \
  'any(.paths[]; .path == $selected)
    and all(.paths[]; .path != $dev and .path != $static)' \
  "$OCI_DEPLOYMENT_INVENTORY/inventory.json" >/dev/null
"$JQ_BIN" -e --argjson expected "$GLIBC_CATALOG_JSON" \
  '.platforms[0].packages.artifacts == [$expected]
    and .platforms[0].transaction.artifacts == [$expected]' \
  "$OCI_DEPLOYMENT_ARTIFACT/deployment.json" >/dev/null

# Image admission needs runtime roots and native envelopes. Release
# probes retain their own tools and debug outputs separately.
"$JQ_BIN" -e --arg runtime "$QUALIFIED_PACKAGE_OUT" \
  --arg dependency "$DEPENDENCY_OUT" \
  --arg envelope "$QUALIFIED_PACKAGE_ENVELOPE" \
  --arg qualification "$QUALIFIED_PACKAGE_QUALIFICATION" \
  --arg debug "$QUALIFIED_PACKAGE_VMLINUX" \
  --arg probe "$QUALIFICATION_TOOL_OUT" \
  'any(.paths[]; .path == $runtime)
    and any(.paths[]; .path == $dependency)
    and any(.paths[]; .path == $envelope)
    and all(.paths[]; .path != $qualification and .path != $debug and .path != $probe)' \
  "$QUALIFIED_IMAGE_INVENTORY/inventory.json" >/dev/null
"$JQ_BIN" -e 'length == 1 and .[0].apm.qualification == null
  and .[0].apm.deployment != null' "$QUALIFIED_IMAGE/installed.json" >/dev/null
"$JQ_BIN" -e --arg runtime "$QUALIFIED_PACKAGE_OUT" \
  --arg debug "$QUALIFIED_PACKAGE_VMLINUX" \
  --arg probe "$QUALIFICATION_TOOL_OUT" \
  'any(.paths[]; .path == $runtime)
    and any(.paths[]; .path == $debug)
    and any(.paths[]; .path == $probe)' \
  "$RELEASE_QUALIFICATION_INVENTORY/inventory.json" >/dev/null
"$JQ_BIN" -e --arg debug "$QUALIFIED_PACKAGE_VMLINUX" \
  --arg probe "$QUALIFICATION_TOOL_OUT" \
  'any(.artifacts[]; .selector.output == "vmlinux" and .path == $debug)
    and any(.artifacts[]; .selector.package == "native-projection-qualification-tool" and .path == $probe)' \
  "$QUALIFIED_PACKAGE_QUALIFICATION/qualification.json" >/dev/null

mkdir -p "$out"
echo PASS > "$out/result"
