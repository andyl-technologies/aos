# XZ disk image compression script extracted from modules/image/_formats.nix.
# Embedded via builtins.readFile after store path and format variable exports.

mkdir -p "$out"

if [ "$SOURCE_IS_ZSTD" = "1" ]; then
  "$ZSTD" -d --no-progress \
    "$SOURCE_IMAGE/$SOURCE_DISK_FILENAME" \
    -o source.bin
  source_file=source.bin
else
  source_file="$SOURCE_IMAGE/$SOURCE_DISK_FILENAME"
fi

expected_virtual_size=$("$JQ" -er '.virtualSizeBytes' "$RAW_IMAGE/$RAW_DELIVERY_FILENAME")
source_bytes=$(stat -c %s "$source_file")
source_sha256=$(sha256sum "$source_file" | cut -d ' ' -f1)

if [ "$SOURCE_IS_ZSTD" = "1" ]; then
  if [ "$source_bytes" -ne "$expected_virtual_size" ]; then
    echo "decompressed raw image size does not match virtualSizeBytes" >&2
    exit 1
  fi
  expected_logical_sha256=$("$JQ" -er '.logicalDiskSha256' "$RAW_IMAGE/$RAW_DELIVERY_FILENAME")
  if [ "$source_sha256" != "$expected_logical_sha256" ]; then
    echo "decompressed raw image SHA-256 does not match logicalDiskSha256" >&2
    exit 1
  fi
fi

# Pin single-threaded CRC64 XZ compression inside Nix sandboxes so outputs stay
# bit-for-bit deterministic without cross-derivation CPU contention (analogous
# to zstd `-T1` here vs bounded `-T4 --block-size=25165824` in
# `aos-image-finalizer`).
"$XZ" "-$XZ_LEVEL" -T1 --check=crc64 -q -c -- "$source_file" > "$out/$IMAGE_FILENAME"

filename="$IMAGE_FILENAME"
byte_size=$(stat -c %s "$out/$filename")
max_download_mib="$MAX_DOWNLOAD_MIB"
if [ "$byte_size" -gt $(( max_download_mib * 1048576 )) ]; then
  echo "$IMAGE_FORMAT image is $byte_size bytes and exceeds its $max_download_mib MiB download contract" >&2
  exit 1
fi

# Verify stream framing/CRC64 explicitly and avoid a `/bin/sh` pipeline so any
# `xz` decompression error fails closed.
"$XZ" -t -q -- "$out/$filename"
"$XZ" -d -q -c -- "$out/$filename" > reconstructed.bin
reconstructed_sha256=$(sha256sum reconstructed.bin | cut -d ' ' -f1)
rm -f reconstructed.bin
if [ "$reconstructed_sha256" != "$source_sha256" ]; then
  echo "$IMAGE_FORMAT round-trip decompression does not match source bytes" >&2
  exit 1
fi

sha256=$(sha256sum "$out/$filename" | cut -d ' ' -f1)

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
   | .compression = "xz"
   | .byteSize = $byteSize
   | .artifactBudgetsMiB.download = $maxDownloadMiB
   | .sha256 = $sha256
   | .compatibleTargets = $compatibleTargets
   | .virtualSizeBytes = $expectedVirtualSize' \
  "$RAW_IMAGE/$RAW_DELIVERY_FILENAME" > "$out/$CONVERTED_DELIVERY_FILENAME"
cp "$RAW_IMAGE/$RAW_METADATA_FILENAME" "$out/$CONVERTED_METADATA_FILENAME"
