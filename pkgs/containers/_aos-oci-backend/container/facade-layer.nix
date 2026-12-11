##! OCI backend PATH facade over ordered package roots.
##!
##! The facade scans each selected package's `bin` directory in package order,
##! followed by each `sbin` directory in that same order. This builder
##! realizes the ordering without import-from-derivation: it scans the already
##! realized roots in its build sandbox, selects the first executable for each
##! name, records every shadowed collision, and emits `/usr/bin` symlinks.
{
  lib,
  pkgs,
  oci,
  packageRoots,
  referenceGraph,
  explicit ? [],
  expectedCollisions ? [],
  pname ? "aos-container-baked-facade",
  layerName ? "baked-facade",
}: let
  rootPaths = map (oci.common.validateStorePath "facade package root") packageRoots;
  normalizeExplicit = index: entry: {
    name = let
      path = oci.common.validatePath "facade explicit[${toString index}].name" "/usr/bin/${entry.name}";
    in
      builtins.baseNameOf path;
    target = oci.common.validateStoreFile "facade explicit[${toString index}].target" entry.target;
  };
  explicitEntries = lib.imap normalizeExplicit explicit;
  checkedExpectedCollisions =
    if
      builtins.isList expectedCollisions
      && lib.all
      (name: builtins.isString name && builtins.match "[A-Za-z0-9][A-Za-z0-9._+-]*" name != null)
      expectedCollisions
      && builtins.length expectedCollisions == builtins.length (lib.unique expectedCollisions)
    then expectedCollisions
    else oci.common.fail "facade expectedCollisions must contain unique executable names";
  validated =
    if packageRoots == []
    then oci.common.fail "facade packageRoots must not be empty"
    else if !builtins.isAttrs referenceGraph || !(referenceGraph.passthru.referenceGraph or false)
    then oci.common.fail "facade referenceGraph must be produced by mkReferenceGraph"
    else if builtins.match "^[A-Za-z0-9][A-Za-z0-9._-]*$" layerName == null
    then oci.common.fail "facade layerName is invalid"
    else builtins.deepSeq [explicitEntries checkedExpectedCollisions] true;
  facadeCommon = import ./facade-common.nix {inherit lib;};
  rootArguments = lib.concatMapStringsSep " " lib.escapeShellArg rootPaths;
  explicitScripts = facadeCommon.explicitFacadeScripts {
    binDir = "root/usr/bin";
    entriesFile = "entries.jsonl";
    collisionsFile = "collisions.jsonl";
    allowedPathsFile = "allowed-store-paths";
    inherit explicitEntries;
  };
  facadeSpec = {
    schema = "aos.container.facade-policy/v1";
    inherit layerName;
    directoryOrder = ["bin" "sbin"];
    packageRoots = rootPaths;
    explicit = explicitEntries;
    expectedCollisions = checkedExpectedCollisions;
  };
in
  builtins.deepSeq validated (pkgs.mkDerivation {
    inherit pname;
    version = "1";
    src = null;
    buildDeps = [
      pkgs.bash
      pkgs.coreutils
      pkgs.findutils
      pkgs.gzip
      pkgs.jq
      pkgs.tar
      referenceGraph
    ];
    # These roots are inspected as payload, never executed by the builder.
    inherit packageRoots;

    outputChecks.out = {};
    inherit facadeSpec;
    unsafeDiscardReferences.out = true;
    dontStrip = true;
    dontNukeRefs = true;

    phases = [
      {
        name = "build";
        script = ''
          set -eu
          export LC_ALL=C
          export SOURCE_DATE_EPOCH=1
          umask 022

          ${oci.common.archiveScript}
          ${oci.common.jsonScript}
          ${oci.common.realizedStorePolicyScript}
          verify_archive_tools

          jq -e '
            .schema == "aos.reference-graph/v1"
            and (.paths | type == "array")
            and ([.paths[].path] | length == (unique | length))
          ' ${referenceGraph}/inventory.json >/dev/null
          jq -r '.paths[].path' ${referenceGraph}/inventory.json \
            | sort -u > allowed-store-paths

          mkdir -p root/usr/bin "$out"
          : > entries.jsonl
          : > collisions.jsonl

          ${facadeCommon.facadeHelperScript}

          ${explicitScripts}

          populate_facade_tree root/usr/bin entries.jsonl collisions.jsonl allowed-store-paths ${rootArguments}

          # Compare one line per record, without deduplication: an additional
          # provider for an already reviewed command is a new collision and
          # must fail admission rather than hiding behind the allowed name.
          jq -r '.name' collisions.jsonl > collision-names.actual
          jq -r '.facadeSpec.expectedCollisions[]' "$NIX_ATTRS_JSON_FILE" \
            > collision-names.expected
          if ! cmp collision-names.expected collision-names.actual; then
            echo "baked facade collisions differ from the reviewed policy" >&2
            exit 1
          fi

          jq -s '.' entries.jsonl > entries.pretty.json
          jq -s '.' collisions.jsonl > collisions.pretty.json
          jq -S \
            --slurpfile entries entries.pretty.json \
            --slurpfile collisions collisions.pretty.json \
            '.facadeSpec + {
              entries: $entries[0],
              collisions: $collisions[0]
            }' "$NIX_ATTRS_JSON_FILE" > facade.pretty.json

          make_gzip_layer root members layer.tar "$out/blob"
          diffid_hex=$(sha256sum layer.tar | cut -d ' ' -f 1)
          diffid_size=$(stat -c %s layer.tar)
          blob_hex=$(sha256sum "$out/blob" | cut -d ' ' -f 1)
          blob_size=$(stat -c %s "$out/blob")

          printf 'sha256:%s' "$diffid_hex" > "$out/diffid"
          printf '%s' "$diffid_size" > "$out/uncompressed-size"
          printf 'sha256:%s' "$blob_hex" > "$out/blob-digest"
          printf '%s' "$blob_size" > "$out/blob-size"

          jq -S -n \
            --arg mediaType ${lib.escapeShellArg oci.common.layerMediaType} \
            --arg digest "sha256:$blob_hex" \
            --argjson size "$blob_size" \
            '{mediaType: $mediaType, digest: $digest, size: $size}' \
            > descriptor.pretty.json
          write_compact_json descriptor.pretty.json "$out/descriptor.json"

          jq -S \
            --arg digest "sha256:$blob_hex" \
            --arg diffid "sha256:$diffid_hex" \
            --argjson compressedSize "$blob_size" \
            --argjson uncompressedSize "$diffid_size" \
            '. + {
              digest: $digest,
              diffID: $diffid,
              compressedSize: $compressedSize,
              uncompressedSize: $uncompressedSize
            }' facade.pretty.json > facade.complete.json
          write_compact_json facade.complete.json "$out/facade.json"

          rm -f \
            layer.tar members allowed-store-paths entries.jsonl collisions.jsonl \
            collision-names.actual collision-names.expected \
            entries.pretty.json collisions.pretty.json facade.pretty.json \
            facade.complete.json descriptor.pretty.json
        '';
      }
    ];

    passthru = {
      ociLayer = true;
      facadeLayer = true;
      inherit layerName;
      mediaType = oci.common.layerMediaType;
    };

    meta.description = "Ordered baked-package executable facade OCI layer";
  })
