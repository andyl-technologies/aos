# Assemble the UEFI-bootable GPT raw disk image (ESP + A/B root and optional
# dm-verity hash partitions). Invoked via AOS Bash by _image-builder.nix.
set -eu

: "${AOS_IMAGE_NAME:?}" "${AOS_ESP_TREE:?}" "${AOS_EXTRA_FIRMWARE_FREE_MIB:?}" \
  "${AOS_ESP_START_SECTOR:?}" "${AOS_BASH:?}" "${AOS_POPULATE_ESP_SH:?}" \
  "${AOS_VERITY_ENABLED:?}" "${AOS_ESP_GUID:?}" "${AOS_ROOT_GUID:?}" \
  "${AOS_VERITY_GUID:?}"

echo "==> Building UEFI-bootable disk image for AOS ${AOS_IMAGE_NAME}"

# ── 1. Root image from the shared rootfs helper ─────────────
cp "$ROOT_IMG" root.img
chmod u+w root.img
root_bytes=$(cat "$ROOT_SIZE_FILE")
if [ $(( root_bytes % 512 )) -ne 0 ]; then
  echo "root image size must be sector-aligned" >&2
  exit 1
fi
if [ "$root_bytes" -gt $(( MAX_ROOT_MIB * 1048576 )) ]; then
  echo "root image exceeds its $MAX_ROOT_MIB MiB artifact contract" >&2
  exit 1
fi
initrd_bytes=$(stat -L -c %s "$INITRD")
if [ "$initrd_bytes" -gt $(( MAX_INITRD_MIB * 1048576 )) ]; then
  echo "initrd exceeds its $MAX_INITRD_MIB MiB artifact contract" >&2
  exit 1
fi
runtime_closure_bytes=$(jq -er '.actual.closureBytes' "$RUNTIME_CLOSURE_REPORT")
echo "    root image: $(( root_bytes / 1048576 )) MiB"

# ── 2. Selected boot-platform tree ─────────────────────
echo "==> Copying selected boot-platform artifacts"
mkdir -p esp
cp -R "${AOS_ESP_TREE}/esp/." esp/
chmod -R u+w esp

# ── 3. Create vfat ESP image ────────────────────────────────
# FAT32 is what UEFI reads. mkfs.vfat has no -d flag, so we
# create an empty image, then use mtools to populate
# it from the esp/ directory -- sandbox-compatible, no loopback
# mount needed. MTOOLS_SKIP_CHECK=1 is required because mcopy
# otherwise refuses to write to a plain file with no
# ~/.mtoolsrc entry.
# Size the ESP from the installed set plus one complete inactive
# publication transaction. At peak that transaction retains the
# known-good normal UKI and both recovery copies while temporary
# bytes hold the new normal UKI, inactive recovery copy, loader
# entry, and measured-boot sidecars. Add 32 MiB for FAT metadata,
# round up to MiB, and keep a 128 MiB FAT32 comfort floor.
# Use apparent bytes rather than allocated blocks. UKIs may contain
# sparse padding between PE sections, but FAT must store every
# logical byte when the file is copied onto the ESP.
esp_content_bytes=$(du -sb esp | cut -f1)
transaction_bytes=$(cat "${AOS_ESP_TREE}/transaction-size-bytes")
esp_required_bytes=$(( esp_content_bytes + transaction_bytes + 33554432 + AOS_EXTRA_FIRMWARE_FREE_MIB * 1048576 ))
echo "$esp_content_bytes" > esp-content-bytes
echo "$transaction_bytes" > esp-transaction-bytes
echo "$esp_required_bytes" > esp-required-bytes
uki_bytes=$(stat -c %s "$UKI_PATH")
if [ "$esp_required_bytes" -gt $(( MAX_ESP_MIB * 1048576 )) ]; then
  echo "ESP payload exceeds its $MAX_ESP_MIB MiB artifact contract" >&2
  exit 1
fi
if [ "$uki_bytes" -gt $(( MAX_UKI_MIB * 1048576 )) ]; then
  echo "UKI exceeds its $MAX_UKI_MIB MiB artifact contract" >&2
  exit 1
fi
# Preserve stable partition geometry while recording the observed
# peak transaction requirement in image-info.json.
esp_mib=$MAX_ESP_MIB
esp_bytes=$(( esp_mib * 1048576 ))
esp_sectors=$(( esp_bytes / 512 ))
root_start_sector=$(( AOS_ESP_START_SECTOR + esp_sectors ))

echo "==> Creating vfat ESP image ($esp_mib MiB)"
truncate -s "$esp_bytes" esp.img
mkfs.vfat -F 32 -n ESP esp.img
export MTOOLS_SKIP_CHECK=1
"${AOS_BASH}" "${AOS_POPULATE_ESP_SH}" esp esp.img

# ── 4. Assemble final GPT image ─────────────────────────────
root_sectors=$(( ROOT_PARTITION_MIB * 2048 ))
# The dm-verity hash tree rides in a `root-a-hash`
# partition immediately after root-a, sized from the build-time
# root-verity-size-bytes and rounded up to a 1 MiB (2048-sector)
# boundary. hash_sectors stays 0 (and the whole block is gated off)
# on the non-verity path.
# sfdisk aligns implicit partition starts independently. Compute
# every start here instead so the partition table, image writes,
# and final disk size agree even when root.img is not MiB-sized.
hash_start_sector=$(( (root_start_sector + root_sectors + 2047) / 2048 * 2048 ))
hash_sectors=0
if [ "$AOS_VERITY_ENABLED" = "1" ]; then
  verity_bytes=$(cat "$VERITY_SIZE_FILE")
  if [ "$verity_bytes" -gt $(( MAX_VERITY_MIB * 1048576 )) ]; then
    echo "verity tree exceeds its $MAX_VERITY_MIB MiB artifact contract" >&2
    exit 1
  fi
  hash_sectors=$(( MAX_VERITY_MIB * 2048 ))
  echo "    root-a-hash: $(( hash_sectors / 2048 )) MiB verity tree"
fi

# 1 MiB (2048 sectors) at the start for GPT header + alignment,
# plus 1 MiB at the end for the backup GPT header.
root_b_start_sector=$(( (hash_start_sector + hash_sectors + 2047) / 2048 * 2048 ))
hash_b_start_sector=$(( (root_b_start_sector + root_sectors + 2047) / 2048 * 2048 ))
disk_sectors=$(( hash_b_start_sector + hash_sectors + 2048 ))
disk_bytes=$(( disk_sectors * 512 ))
echo "==> Assembling $(( disk_bytes / 1048576 )) MiB GPT image"
truncate -s "$disk_bytes" image.raw

# Partition 1 is the ESP (type GUID C12A7328-...); partition 2
# is the root A slot, followed by its optional verity tree, then an
# equally-sized empty root B slot and optional B verity tree. Swap
# and /var are carved from the trailing unallocated space by
# systemd-repart on first boot.
{
  printf 'label: gpt\n'
  printf 'start=%s, size=%s, type=%s, name="ESP"\n' "$AOS_ESP_START_SECTOR" "$esp_sectors" "$AOS_ESP_GUID"
  printf 'start=%s, size=%s, type=%s, name="root-a"\n' "$root_start_sector" "$root_sectors" "$AOS_ROOT_GUID"
  if [ "$AOS_VERITY_ENABLED" = "1" ]; then
    printf 'start=%s, size=%s, type=%s, name="root-a-hash"\n' "$hash_start_sector" "$hash_sectors" "$AOS_VERITY_GUID"
  fi
  printf 'start=%s, size=%s, type=%s, name="root-b"\n' "$root_b_start_sector" "$root_sectors" "$AOS_ROOT_GUID"
  if [ "$AOS_VERITY_ENABLED" = "1" ]; then
    printf 'start=%s, size=%s, type=%s, name="root-b-hash"\n' "$hash_b_start_sector" "$hash_sectors" "$AOS_VERITY_GUID"
  fi
} | sfdisk image.raw

echo "    Writing ESP at sector ${AOS_ESP_START_SECTOR}"
dd if=esp.img of=image.raw bs=512 seek="${AOS_ESP_START_SECTOR}" conv=notrunc status=none
echo "    Writing root at sector $root_start_sector"
dd if=root.img of=image.raw bs=512 seek=$root_start_sector conv=notrunc status=none
if [ "$AOS_VERITY_ENABLED" = "1" ]; then
  echo "    Writing root-a-hash at sector $hash_start_sector"
  dd if="$VERITY_IMG" of=image.raw bs=512 seek=$hash_start_sector conv=notrunc status=none
  echo "$(( hash_sectors / 2048 ))" > hash-size-mib
fi

echo "$root_bytes" > root-size-bytes
echo "$esp_mib" > esp-size-mib
echo "$(( AOS_ESP_START_SECTOR * 512 ))" > esp-offset-bytes
echo "$(( esp_sectors * 512 ))" > esp-partition-size-bytes
echo "$(( root_start_sector * 512 ))" > root-offset-bytes
echo "$(( root_sectors * 512 ))" > root-partition-size-bytes
echo "$(( root_b_start_sector * 512 ))" > root-b-offset-bytes
echo "$(( root_sectors * 512 ))" > root-b-partition-size-bytes
if [ "$AOS_VERITY_ENABLED" = "1" ]; then
  echo "$(( hash_start_sector * 512 ))" > hash-offset-bytes
  echo "$(( hash_sectors * 512 ))" > hash-partition-size-bytes
  echo "$(( hash_b_start_sector * 512 ))" > hash-b-offset-bytes
  echo "$(( hash_sectors * 512 ))" > hash-b-partition-size-bytes
fi
echo "==> Image assembly complete"
