# Initrd archive and native deployment attachment contract check extracted from
# tests/build/initrd-stage-contract.nix.
# Embedded via builtins.readFile after tool/input store paths are assigned and
# the generated command/file check placeholders are substituted.

set -eu

check_image_command() {
  cmd_name=$1
  target=$2
  retained=$3
  test "$(readlink "root-tree/usr/bin/$cmd_name")" = "$target"
  test -f "$retained"
  test ! -L "$retained"
  test -x "$retained"
  "$cmp_bin" "$target" "$retained"
}

check_early_file() {
  retained=$1
  source_path=$2
  etc_path=$3
  mode=$4
  "$cmp_bin" "$retained" "$source_path"
  "$awk_bin" \
    -v path="$etc_path" \
    -v mode="$mode" \
    '$1 == path { found = 1; if ($3 != mode || $5 != 0 || $6 != 0) exit 1 }
     END { if (!found) exit 1 }' "$image_metadata"
}

# Verify positive retention as well as refusal of incidental
# catalog references: an allowlist alone cannot detect omissions.
"$jq_bin" -r --arg root "$initrd" '
  .initrd[] | select(.path == $root) | .references[]
' "$NIX_ATTRS_JSON_FILE" | sort -u > actual-references
sort -u "$initrd/reference-roots" > expected-references
"$cmp_bin" expected-references actual-references

archive_path=$(dirname "$(readlink -f "$initrd/initrd.img")")
"$jq_bin" -e --arg archive "$archive_path" '
  [.initrd[] | select(.path == $archive)] as $archives
  | ($archives | length) == 1 and $archives[0].references == []
' "$NIX_ATTRS_JSON_FILE" >/dev/null
"$awk_bin" -v forbidden="$glibc_dev" '
  $0 == forbidden { exit 1 }
' "$initrd_closure/store-paths"

"$fixture_bin" \
  image-assembly-contract "$assembly" initrd-native-contract-check
mkdir initrd-tree root-tree
"$zstd_bin" -dc < "$initrd/initrd.img" > initrd.cpio
# Resolve cpio's deferred hardlinks before extraction so directory
# permissions are restored after every child, even across directories.
"$bsdtar_bin" --format=pax -cf initrd.tar @initrd.cpio
"$bsdtar_bin" -xpf initrd.tar -C initrd-tree
"$python3_bin" "$module_hardlinks_script" initrd-tree "$module_tree"
"$fsck_erofs_bin" --extract=root-tree "$assembly/inputs/root.img"

# Commands from both bin and sbin belong to the selected immutable
# system profile. Verify the exported link and its retained bytes.
test "$(readlink root-tree/usr/sbin)" = bin
@IMAGE_COMMAND_CHECKS@

# Boot restoration must bind to the selected lower effect, rather
# than infer ownership from whichever file is visible at reboot.
lower_effect=root-tree/usr/lib/aos/configuration-lower-effect
test -f "$lower_effect"
test ! -L "$lower_effect"
printf '%s\n' "$configuration_lower_effect" > expected-lower-effect
"$cmp_bin" expected-lower-effect "$lower_effect"

# Early services must find their canonical file prerequisites in
# the shipped content and metadata before native activation starts.
@EARLY_FILE_CHECKS@

"$fixture_bin" \
  image-assembly-attachments "$assembly" initrd-native-contract-check \
  initrd-tree root-tree
"$python3_bin" "$native_contract_script" \
  "$assembly" "$initrd/initrd-stage-contract.json" initrd-tree root-tree \
  "$package_runtime" \
  "$boot_metadata_binding" \
  "$linux_pkg" \
  "$aos_pkg" \
  "$qemu_pkg"
mkdir -p "$out"
printf 'PASS\n' > "$out/result"
