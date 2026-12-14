# shellcheck shell=bash
# Exercises the canonical build serializer with actual signed file artifacts.
# Invoked by tests/effects/image-metadata.nix with explicit tool path env vars.
set -eu

mkdir -p "$out" tree
printf '%s\n' 'actual source-built filesystem fixture' > tree/identity
"$MKFS_EROFS" root.img tree
"$VERITYSETUP" format root.img root.verity --root-hash-file root.roothash
"$VERITYSETUP" verify root.img root.verity "$(cat root.roothash)"

truncate -s 12M image.raw
"$SFDISK" image.raw <<'TABLE'
label: gpt
unit: sectors
start=2048,size=2048,type=U,name=ESP
start=4096,size=2048,type=L,name=root-a
start=6144,size=2048,type=L,name=root-a-hash
start=8192,size=2048,type=L,name=root-b
start=10240,size=2048,type=L,name=root-b-hash
TABLE
dd if=root.img of=image.raw bs=512 seek=4096 conv=notrunc status=none
dd if=root.verity of=image.raw bs=512 seek=6144 conv=notrunc status=none
"$SFDISK" --json image.raw > table.json

"$OPENSSL" req -new -x509 -newkey rsa:2048 -nodes \
  -subj /CN=AOS-metadata-protocol-fixture -keyout key.pem -out cert.pem -days 1
"$SBSIGN" --key key.pem --cert cert.pem \
  --output uki-a.efi "$EFI_STUB"
cp uki-a.efi uki-b.efi
"$SBVERIFY" --cert cert.pem uki-a.efi
"$SBVERIFY" --cert cert.pem uki-b.efi
cp uki-a.efi systemd-boot.efi

truncate -s 1M esp.img
"$MKFS_VFAT" esp.img
"$MCOPY" -i esp.img uki-a.efi ::normal-a.efi
dd if=esp.img of=image.raw bs=512 seek=2048 conv=notrunc status=none
fat_id=$("$BLKID" -p -s UUID -o value esp.img)
"$ZSTD" -q image.raw -o disk.zst

"$JQ" -n --arg fat "$fat_id" '{version:"metadata-fixture",system_variant:"protocol-fixture",
  platform:"x86_64-linux",root_filesystem:"root.img",verity_tree:"root.verity",
  root_hash:"root.roothash",normal_a:{artifact:"uki-a.efi",measurement:null,measurement_signature:null},
  normal_b:{artifact:"uki-b.efi",measurement:null,measurement_signature:null},
  recovery_a:null,recovery_b:null,bootloader:"systemd-boot.efi",logical_disk:"image.raw",
  partition_table:"table.json",fat_volume_id:$fat,
  raw_format:"disk.zst",raw_filename:"disk.zst",secure_boot_certificate:"cert.pem"}' > input.json

# An optimised store certificate remains a valid signing input, but
# the strict reader must reject it until captured into a private file.
ln cert.pem cert-alias.pem
chmod 0444 cert.pem
test "$(stat -c %h cert.pem)" -eq 2
certificate_digest="sha256:$(sha256sum cert.pem | cut -d ' ' -f1)"
if "$AOS_IMAGE_METADATA" hardlinked.json < input.json 2> hardlinked-error; then
  echo 'serializer accepted a multiply linked certificate' >&2
  exit 1
fi
case "$(cat hardlinked-error)" in
  *"digest input must be a single-link regular file"*) ;;
  *) cat hardlinked-error >&2; exit 1 ;;
esac

certificate_capture=$(mktemp -d "$PWD/metadata-certificate.XXXXXXXX")
cp -- cert.pem "$certificate_capture/db.crt"
chmod 0600 "$certificate_capture/db.crt"
test -f "$certificate_capture/db.crt" && test ! -L "$certificate_capture/db.crt"
test "$(stat -c %h "$certificate_capture/db.crt")" -eq 1
test "$(sha256sum cert.pem | cut -d ' ' -f1)" = \
  "$(sha256sum "$certificate_capture/db.crt" | cut -d ' ' -f1)"

"$JQ" --arg certificate "$certificate_capture/db.crt" \
  '.secure_boot_certificate = $certificate' input.json > captured-input.json
"$AOS_IMAGE_METADATA" "$out/image-info.json" < captured-input.json
"$JQ" -e --arg digest "$certificate_digest" \
  '.secure_boot_certificate_sha256 == $digest' "$out/image-info.json"
test "$(stat -c '%h:%a' cert.pem)" = 2:444

"$JQ" '.secure_boot_certificate = null' input.json > unsigned-input.json
"$AOS_IMAGE_METADATA" unsigned.json < unsigned-input.json
"$JQ" -e '.secure_boot_certificate_sha256 == null' unsigned.json

root_digest="sha256:$(sha256sum root.img | cut -d ' ' -f1)"
disk_digest="sha256:$(sha256sum image.raw | cut -d ' ' -f1)"
uki_digest="sha256:$(sha256sum uki-b.efi | cut -d ' ' -f1)"
"$JQ" -e --arg root "$root_digest" --arg disk "$disk_digest" --arg uki "$uki_digest" \
  '.schema_version == "aos.image.metadata/v1" and .root.filesystem_sha256 == $root
    and .disk.logical.sha256 == $disk and .efi.normal_b.artifact.sha256 == $uki
    and .efi.normal_b.artifact.path == "uki-b.efi" and .disk.layout.root_a_start == 4096
    and (has("assembly_digest") | not) and (has("capabilities") | not)
    and (has("schemaVersion") | not)' "$out/image-info.json"

printf 'changed\n' >> root.img
if "$AOS_IMAGE_METADATA" rejected.json < captured-input.json; then
  echo 'serializer accepted filesystem bytes outside the committed partition' >&2
  exit 1
fi
