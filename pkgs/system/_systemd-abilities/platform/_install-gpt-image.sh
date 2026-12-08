# Install the finalized GPT disk image, OTA payloads, metadata, delivery
# envelope, and optional signed recovery bundle manifest.
# Invoked via AOS Bash by _image-builder.nix.
set -eu

: "${AOS_MEASURED_BOOT_ENABLED:?}" "${AOS_RECOVERY_ENABLED:?}" \
  "${AOS_VERITY_ENABLED:?}" "${AOS_OPENSSL:?}" "${AOS_DELIVERY_COMPRESSION_ARGS:?}" \
  "${AOS_SFDISK:?}" "${AOS_BLKID:?}" "${AOS_JQ:?}" "${AOS_IMAGE_METADATA_BIN:?}" \
  "${AOS_SYSTEM_VARIANT:?}" "${AOS_RAW_METADATA_FILENAME:?}" \
  "${AOS_RAW_DELIVERY_FILENAME:?}" "${AOS_BUDGETS_JSON:?}"

mkdir -p "$out"

# OTA payloads: the imported raw-image store path is also the
# authenticated source for inactive-slot staging. These files are
# copied to block devices/ESP without parsing the enclosing GPT.
mv root.img "$out/root.img"
cp "$UKI_PATH" "$out/uki-a.efi"
cp "$UKI_B_PATH" "$out/uki-b.efi"
cp "esp/$IMAGE_SDBOOT_PATH" "$out/systemd-boot.efi"

if [ "$AOS_MEASURED_BOOT_ENABLED" = "1" ]; then
  cp "$UKI_MEASUREMENT_PATH" "$out/uki-a.efi.measurement"
  cp "$UKI_MEASUREMENT_SIG_PATH" "$out/uki-a.efi.measurement.sig"
  cp "$UKI_B_MEASUREMENT_PATH" "$out/uki-b.efi.measurement"
  cp "$UKI_B_MEASUREMENT_SIG_PATH" "$out/uki-b.efi.measurement.sig"
  for slot in a b; do
    "${AOS_OPENSSL}" dgst -sha256 -verify "$PCR_PUBLIC_KEY" \
      -signature "$out/uki-$slot.efi.measurement.sig" \
      "$out/uki-$slot.efi.measurement"
  done
fi

if [ "$AOS_RECOVERY_ENABLED" = "1" ]; then
  : "${AOS_RECOVERY_ENTRY_A_PATH:?}" "${AOS_RECOVERY_ENTRY_B_PATH:?}"
  cp "$RECOVERY_A_PATH" "$out/recovery-a.efi"
  cp "$RECOVERY_B_PATH" "$out/recovery-b.efi"
  cp "esp/${AOS_RECOVERY_ENTRY_A_PATH}" "$out/recovery-a.conf"
  cp "esp/${AOS_RECOVERY_ENTRY_B_PATH}" "$out/recovery-b.conf"
fi

if [ "$AOS_VERITY_ENABLED" = "1" ]; then
  cp "$VERITY_IMG" "$out/root.verity"
  cp "$ROOT_HASH_FILE" "$out/root.roothash"
  cp "$ROOT_HASH_SIG_FILE" "$out/root.roothash.p7s"
fi

virtual_size_bytes=$(stat -c %s image.raw)
esp_content_bytes=$(cat esp-content-bytes)
esp_transaction_bytes=$(cat esp-transaction-bytes)
esp_required_bytes=$(cat esp-required-bytes)
esp_partition_size_bytes=$(cat esp-partition-size-bytes)

# The direct-delivery object is compressed as a whole so empty
# inactive slots and fixed partition headroom cost almost nothing
# on the wire. The logical disk digest below still authenticates
# the exact bytes reconstructed before writing physical media.
# shellcheck disable=SC2086
zstd $AOS_DELIVERY_COMPRESSION_ARGS \
  image.raw -o "$out/$IMAGE_FILENAME"
disk_size_bytes=$(stat -c %s "$out/$IMAGE_FILENAME")
if [ "$disk_size_bytes" -gt $(( MAX_DOWNLOAD_MIB * 1048576 )) ]; then
  echo "compressed raw image exceeds its $MAX_DOWNLOAD_MIB MiB download contract" >&2
  exit 1
fi
disk_sha256=$(sha256sum "$out/$IMAGE_FILENAME" | cut -d ' ' -f1)

# Canonical provider facts bind actual finalized files and the
# observed GPT. The delivery envelope describes their encoding.
"${AOS_SFDISK}" --json image.raw > partition-table.json
fat_volume_id=$("${AOS_BLKID}" -p -s UUID -o value esp.img)
metadata_certificate=""
if [ -n "$SB_CERT" ]; then
  # Store optimisation may hardlink the public signing input. The
  # strict metadata reader digests a private copy of the same bytes.
  certificate_capture=$(mktemp -d "$PWD/metadata-certificate.XXXXXXXX")
  metadata_certificate="$certificate_capture/db.crt"
  cp -- "$SB_CERT" "$metadata_certificate"
  chmod 0600 "$metadata_certificate"
  test -f "$metadata_certificate" && test ! -L "$metadata_certificate"
  test "$(stat -c %h "$metadata_certificate")" -eq 1
  test "$(sha256sum "$SB_CERT" | cut -d ' ' -f1)" = \
    "$(sha256sum "$metadata_certificate" | cut -d ' ' -f1)"
fi

verity_json=false
[ "$AOS_VERITY_ENABLED" = "1" ] && verity_json=true
measured_json=false
[ "$AOS_MEASURED_BOOT_ENABLED" = "1" ] && measured_json=true
recovery_json=false
[ "$AOS_RECOVERY_ENABLED" = "1" ] && recovery_json=true

"${AOS_JQ}" -n \
  --arg version "$IMAGE_VERSION" --arg variant "$AOS_SYSTEM_VARIANT" \
  --arg platform "$IMAGE_PLATFORM" --arg out "$out" \
  --arg filename "$IMAGE_FILENAME" --arg fat "$fat_volume_id" \
  --arg certificate "$metadata_certificate" \
  --argjson verity "$verity_json" \
  --argjson measured "$measured_json" \
  --argjson recovery "$recovery_json" \
  '{version:$version,system_variant:$variant,platform:$platform,
    root_filesystem:($out+"/root.img"),
    verity_tree:(if $verity then $out+"/root.verity" else null end),
    root_hash:(if $verity then $out+"/root.roothash" else null end),
    normal_a:{artifact:($out+"/uki-a.efi"),
      measurement:(if $measured then $out+"/uki-a.efi.measurement" else null end),
      measurement_signature:(if $measured then $out+"/uki-a.efi.measurement.sig" else null end)},
    normal_b:{artifact:($out+"/uki-b.efi"),
      measurement:(if $measured then $out+"/uki-b.efi.measurement" else null end),
      measurement_signature:(if $measured then $out+"/uki-b.efi.measurement.sig" else null end)},
    recovery_a:(if $recovery then $out+"/recovery-a.efi" else null end),
    recovery_b:(if $recovery then $out+"/recovery-b.efi" else null end),
    bootloader:($out+"/systemd-boot.efi"),logical_disk:"image.raw",
    partition_table:"partition-table.json",fat_volume_id:$fat,
    raw_format:($out+"/"+$filename),raw_filename:$filename,
    secure_boot_certificate:(if $certificate=="" then null else $certificate end)}' \
  > metadata-input.json

"${AOS_IMAGE_METADATA_BIN}" "$out/${AOS_RAW_METADATA_FILENAME}" < metadata-input.json
logical_disk_sha256=$("${AOS_JQ}" -r '.disk.logical.sha256 | ltrimstr("sha256:")' "$out/${AOS_RAW_METADATA_FILENAME}")

"${AOS_JQ}" -S -n \
  --arg name "$IMAGE_NAME" --arg version "$IMAGE_VERSION" \
  --arg architecture "$IMAGE_ARCHITECTURE" --arg platform "$IMAGE_PLATFORM" \
  --arg filename "$IMAGE_FILENAME" --arg sha256 "$disk_sha256" \
  --arg logical "$logical_disk_sha256" \
  --argjson size "$disk_size_bytes" --argjson virtual "$virtual_size_bytes" \
  --argjson installed "$esp_content_bytes" --argjson transaction "$esp_transaction_bytes" \
  --argjson required "$esp_required_bytes" --argjson partition "$esp_partition_size_bytes" \
  --argjson budgets "$AOS_BUDGETS_JSON" \
  '{schemaVersion:2,name:$name,version:$version,architecture:$architecture,
    platform:$platform,format:"raw",filename:$filename,
    mediaType:"application/vnd.aos.disk-image.raw+zstd",compression:"zstd",
    byteSize:$size,virtualSizeBytes:$virtual,sha256:$sha256,
    logicalDiskSha256:$logical,compatibleTargets:["bare-metal"],
    artifactBudgetsMiB:$budgets,
    espBudget:{installedBytes:$installed,transactionBytes:$transaction,
      requiredBytes:$required,partitionBytes:$partition}}' \
  > "$out/${AOS_RAW_DELIVERY_FILENAME}"

if [ "$AOS_RECOVERY_ENABLED" = "1" ]; then
  : "${AOS_SB_DB_KEY:?}" "${AOS_DB_CERTIFICATE:?}"
  component() {
    id=$1
    path=$2
    size=$(stat -c %s "$out/$path")
    digest=$(sha256sum "$out/$path" | cut -d ' ' -f1)
    "${AOS_JQ}" -n \
      --arg id "$id" --arg path "$path" \
      --argjson byteSize "$size" --arg sha256 "$digest" \
      '{id: $id, path: $path, byte_size: $byteSize, sha256: $sha256}'
  }
  components=$(
    {
      component root-image root.img
      component root-verity root.verity
      component root-hash root.roothash
      component normal-uki-a uki-a.efi
      component normal-uki-b uki-b.efi
      component recovery-uki-a recovery-a.efi
      component recovery-uki-b recovery-b.efi
      component recovery-entry-a recovery-a.conf
      component recovery-entry-b recovery-b.conf
      component image-metadata "$AOS_RAW_METADATA_FILENAME"
    } | "${AOS_JQ}" -s .
  )
  "${AOS_JQ}" -S -n \
    --arg schema aos.recovery-bundle/v1 \
    --arg release "$IMAGE_VERSION" \
    --arg architecture "$IMAGE_ARCHITECTURE" \
    --arg platform "$IMAGE_PLATFORM" \
    --argjson recovery_abi "$RECOVERY_ABI" \
    --argjson components "$components" \
    '{schema: $schema, release: $release, architecture: $architecture,
      platform: $platform,
      recovery_abi: $recovery_abi, components: $components}' \
    > "$out/recovery-bundle.json"
  "${AOS_OPENSSL}" dgst -sha256 \
    -sign "${AOS_SB_DB_KEY}" \
    -out "$out/recovery-bundle.json.sig" \
    "$out/recovery-bundle.json"
  "${AOS_OPENSSL}" x509 -pubkey -noout \
    -in "${AOS_DB_CERTIFICATE}" > recovery-bundle-public.pem
  "${AOS_OPENSSL}" dgst -sha256 \
    -verify recovery-bundle-public.pem \
    -signature "$out/recovery-bundle.json.sig" \
    "$out/recovery-bundle.json"
fi
