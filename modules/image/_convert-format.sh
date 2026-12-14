# Format conversion script extracted from modules/image/_formats.nix.
# Embedded via builtins.readFile after store path and format variable exports.

mkdir -p "$out"
zstd -d --no-progress \
  "$RAW_IMAGE/$RAW_DISK_FILENAME" \
  -o image.raw

# VHD defaults to CHS rounding, which would change GPT geometry.
if [ "$FORMAT_FLAG" = "vpc" ]; then
  "$QEMU_IMG" convert -f raw -O "$FORMAT_FLAG" -o force_size=on \
    image.raw \
    "$out/$IMAGE_FILENAME"
else
  "$QEMU_IMG" convert -f raw -O "$FORMAT_FLAG" \
    image.raw \
    "$out/$IMAGE_FILENAME"
fi

filename="$IMAGE_FILENAME"
byte_size=$(stat -c %s "$out/$filename")
max_download_mib="$MAX_DOWNLOAD_MIB"
if [ "$byte_size" -gt $(( max_download_mib * 1048576 )) ]; then
  echo "$IMAGE_FORMAT image is $byte_size bytes and exceeds its $max_download_mib MiB download contract" >&2
  exit 1
fi

sha256=$(sha256sum "$out/$filename" | cut -d ' ' -f1)
virtual_size=$("$QEMU_IMG" info --output=json "$out/$filename" \
  | "$JQ" -er '.["virtual-size"]')
expected_virtual_size=$("$JQ" -er '.virtualSizeBytes' "$RAW_IMAGE/$RAW_DELIVERY_FILENAME")
if [ "$virtual_size" -ne "$expected_virtual_size" ]; then
  echo "converted image virtual size does not match the raw logical disk" >&2
  exit 1
fi

"$JQ" -S \
  --arg format "$IMAGE_FORMAT" \
  --arg filename "$filename" \
  --arg mediaType "$IMAGE_MEDIA_TYPE" \
  --arg sha256 "$sha256" \
  --argjson byteSize "$byte_size" \
  --argjson maxDownloadMiB "$max_download_mib" \
  --argjson expectedVirtualSize "$expected_virtual_size" \
  --argjson compatibleTargets "$IMAGE_TARGETS_JSON" \
  '.format = $format
   | .filename = $filename
   | .schemaVersion = 2
   | .mediaType = $mediaType
   | .compression = "none"
   | .byteSize = $byteSize
   | .artifactBudgetsMiB.download = $maxDownloadMiB
   | .sha256 = $sha256
   | .compatibleTargets = $compatibleTargets
   | .virtualSizeBytes = $expectedVirtualSize' \
  "$RAW_IMAGE/$RAW_DELIVERY_FILENAME" > "$out/$CONVERTED_DELIVERY_FILENAME"
cp "$RAW_IMAGE/$RAW_METADATA_FILENAME" "$out/$CONVERTED_METADATA_FILENAME"
